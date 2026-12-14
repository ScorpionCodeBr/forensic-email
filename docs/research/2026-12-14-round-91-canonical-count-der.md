# Research Round 91 — 2026-12-14 — Canonical-Count Multisig Consumer Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 90's honest limits left a multisig
consumer whose counts are canonical-unknown unread. This round
closes that half; a count of unknown bytes or a depth element
stays unread.

## A count that is 0 or 1 is decidable by forking

The consumer simulation (`_false_result_fails`) stopped at a
second `OP_CHECKMULTISIG` / `OP_CHECKMULTISIGVERIFY` whose key
count or signature count was a canonical unknown result
(round 85: `b"\x01"` or `b""`, which one undecided). But the
count is 0 or 1 and that is the only unknown, so the simulation
now forks over every assignment of the undecided cases, under
the round-88 six-case budget, claiming only when every fork
necessarily fails the false case. The key count — the top
element — resolves first; resuming at the consumer opcode then
locates the signature count under the resolved layout and forks
it the same way, so both counts canonical fork in turn.

That covers a canonical key count under a signature count of 1
(a count of 0 fails execution, a count of 1 leaves an unknown
result the following two verifiers refuse in the false case, in
both the plain and the VERIFY form), a canonical key count with
no signature required (the consumer result is true under both
counts), a canonical signature count under one key (a count of
0 needs no signature — the element below it becomes the dummy
and a known false is verified next — a count of 1 leaves an
unknown result), and both counts canonical.

Reproduced this round against the round-90 code, with honest
Merkle branches at pinned mainnet height 900,030: 2-of-2 plain
forms with a padded-r last slot and each consumer above all
verified as included.

Boundaries kept deliberate. A fork the false case may survive
(one verifier where two are needed, a negated consumer result,
the consumer result dropped before a known true is verified), a
digest of a canonical unknown result as the key count (unknown
bytes again), a strict-DER second slot, a necessarily
unexecuted branch, the pre-activation form and the unpinned
form still verify.

## What changed

- `_false_result_fails` forks a multisig consumer whose key
  count, or whose signature count under a known key count, is
  a canonical unknown result, over the 0/1 assignments of the
  undecided cases under the existing fork budget. Both anchor
  paths inherit it (scriptSig, and the nested P2WSH
  witnessScript through round 72), and `embed_anchor` refuses
  to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-91 passage;
  proof-of-concept README passage and test count.
- Tests 194 → **195/195**, demo clean.

## Honest limits

A multisig consumer whose count is unknown bytes or a depth
element, a depth element in a signature or key slot, and a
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
  rounds 74–90).
- This repo's own verifier (round 90) — reproduced against it
  directly (the forms above verified as included before the
  fix).
