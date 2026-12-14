# Research Round 86 — 2026-12-14 — CHECKMULTISIG Multisig-Consumer Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 85 left the plain form's later slots
under a multisig consumer unread. This round follows it.

## The second multisig pops exactly

Rounds 84–85 simulated a signature-checking consumer of the
plain `OP_CHECKMULTISIG` result. A second multisig consumer
stopped the simulation, but when its counts are simulated
constants it pops exactly its dummy, signatures, counts and
keys, so every slot is decidable the same way:

- **Result as a required signature** (moved above a dummy
  through the alt stack, 1-of-1, plain or VERIFY form): the
  `b"\x01"` case is a non-empty non-DER signature the BIP 66
  encoding check refuses where enforced; the `b""` case is the
  empty signature, which cannot match. Either way the consumer
  fails or leaves false, so the either-way argument claims the
  plain form's later non-DER slot.
- **Result as the only key**: neither canonical form is a key
  that can verify, so the consumer is a known false.
- **Result as the key count** under a signature count of 1: the
  false result is a count of 0 below the signature count, which
  fails execution outright.
- **A canonical unknown result** (round 85) in a signature slot
  reads the same way as the bare result.
- **A 0-of-0 consumer** verified before the result, and an
  **undecidable consumer above the result** verified or dropped
  before it, leave the result exactly where the bare
  `OP_VERIFY` reads it.

Inside the consumer, a known non-empty non-DER slot is a known
false in the plain form and fails the case outright in the
VERIFY form or as the plain form's first slot — reached, the
encoding check refuses it; unreached, an earlier signature
failed to match, leaving the false result the VERIFY form
refuses (round 74's argument, one level down). A count past the
4-byte script-number limit, a key count outside 0..20, or a
signature count outside 0..keys fails the executing case.

Reproduced this round against the round-85 code, with honest
Merkle branches at pinned mainnet height 900,030: 2-of-2 plain
forms with a padded-r last slot followed by each consumer above
all verified as included.

Boundaries kept deliberate. The result as a signature under
`OP_NOT OP_VERIFY`, the result as the signature count (a count
of 0 needs no signature and checks true), a digest of a
canonical unknown result in a signature slot, a canonical
unknown result as the key count (counts that are not simulated
constants stay unread), a strict-DER second slot, a necessarily
unexecuted branch, the pre-activation form and the unpinned
form still verify.

## What changed

- `_false_result_fails` simulates `OP_CHECKMULTISIG` /
  `OP_CHECKMULTISIGVERIFY` consumers per canonical case:
  exact pop count from simulated constant counts, known-false
  reading for impossible or canonical-unknown signature slots
  and too few possibly-matching keys, outright failure for a
  known-false VERIFY form or a non-DER first slot, unknown
  canonical result otherwise (known true at 0 signatures).
  Both anchor paths inherit it (scriptSig, and the nested
  P2WSH witnessScript through round 72), and `embed_anchor`
  refuses to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-86 passage;
  proof-of-concept README passage and test count.
- Tests 189 → **190/190**, demo clean.

## Honest limits

A multisig consumer whose counts are unknown or
canonical-unknown, a depth element in a signature or key slot,
a timelock consumer, a conditional closing one opened before
the form, and numeric or conditional readings of a canonical
unknown result stay unread for encoding; the era gate is
unchanged, so unpinned and pre-activation forms stay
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
  rounds 74–85).
- Bitcoin Wiki, Script: OP_CHECKMULTISIG pops the key count,
  keys, signature count, signatures and the dummy element,
  and pushes true or false (Bitcoin Wiki, consulted
  2026-12-14, via rounds 56–85).
- This repo's own verifier (round 85) — reproduced against it
  directly (the forms above verified as included before the
  fix).
