# Research Round 104 — 2026-12-14 — Digest-Length Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 103 named the exact length of an
affine form's digest among its honest limits: a hash of an
unknown element was the plain `None` placeholder, unknown bytes
of unknown length, so every consumer that needed only the
length claimed nothing.

## A digest's length is exact even when its bytes are not

A hash opcode's output length does not depend on its input:
20 bytes for `OP_RIPEMD160`, `OP_SHA1` and `OP_HASH160`, 32 for
`OP_SHA256` and `OP_HASH256`. The false-result simulation now
carries that length on the placeholder (two sentinel elements,
read through `_digest_length`), and the length alone decides
consumers the placeholder left unread:

- `OP_SIZE` of a digest is the known 20 or 32, including a hash
  of a digest, which sizes by its own opcode, and a digest
  duplicated by `OP_IFDUP`, whose all-zero falsy form keeps its
  length too.
- A numeric opcode (unary, binary, `OP_WITHIN`), an
  `OP_PICK`/`OP_ROLL` index or a multisig count on a digest
  fails the executing case past the four-byte script-number
  limit, like any oversized known operand.
- Equality against anything of another length — a constant, a
  canonical unknown result (0 or 1 byte), an affine form (at
  most five bytes in a surviving execution), the other digest
  length — is a known false.
- As a public key a digest is neither key form (33 or 65 bytes)
  and can never verify, in `OP_CHECKSIG` and in a multisig key
  slot, where it no longer counts as a possibly-matching key.

Its bytes stay unknown, and the readings stop there: truthiness
is undecided (an all-zero digest is false), equality against its
own length (a 32-byte constant, another 32-byte digest) is
undecided, and as a signature 20 or 32 bytes can be strict DER,
so a check on a digest signature stays a canonical unknown
result and a multisig signature slot holding one can still
match.

So a plain form whose later slot carries a non-DER signature,
followed by such a consumer that necessarily fails the false
case (round 83: the true case need not succeed), rejects where
BIP 66 is enforced — reached, the encoding check refuses the
slot; unreached, the false result meets a consumer that
necessarily fails. As in rounds 92–103, the gap was only
observable where exact stack tracking is lost, so the
reproducing forms put the consumer inside a conditional testing
a canonical unknown result, whose other branch returns (round
88's fork), where the false-result simulation is the only
reading. Reproduced this round against the round-103 code, with
honest Merkle branches at pinned mainnet height 900,030: all 13
rejecting forms in the new test — numeric consumers, `OP_SIZE`
of either digest and of a hash of a digest, equality against
another length, a digest index, digest multisig counts, and a
digest key in a check and in a multisig slot — verified as
included before the fix and now reject on both anchor paths
where BIP 66 is enforced (pinned mainnet from 363,725, pinned
Signet at every height), and `embed_anchor` refuses to construct
them.

Three older boundary forms used a digest as their unknown-bytes
example and now reject, so they were updated: round 87's digest
compared with `OP_2 OP_NUMEQUALVERIFY` became equality against
its own 32-byte length, round 91's digest key count was removed
(the canonical-count forks beside it still stand), and round
96's digest `OP_WITHIN` operand became an `OP_IFDUP` depth
element, still unknown bytes.

Boundaries kept deliberate. Equality against the digest's own
length, a digest signature in a check or a multisig slot, a
strict-DER second slot, a necessarily unexecuted branch, the
pre-activation form and the unpinned form still verify.

## What changed

- The digest placeholder carries its exact length:
  `_false_result_fails` builds it at the hash opcodes and reads
  it through `OP_SIZE`, the numeric consumers, equality,
  `OP_PICK`/`OP_ROLL`, `OP_CHECKSIG` and the multisig consumer.
  Both anchor paths inherit it (scriptSig, and the nested
  P2WSH witnessScript through round 72), and `embed_anchor`
  refuses to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-104 passage;
  proof-of-concept README passage and test count (207 → 208).
- Tests 207 → **208/208**, demo clean.

## Honest limits

`OP_ABS` of a sign-crossing form, a multisig consumer whose
count is unknown bytes, an affine count or index whose range
crosses the legal values, and a conditional closing one opened
before the form stay unread for encoding; the era gate is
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
  rounds 74–103).
- The hash-opcode placeholder of rounds 80/84/97, the
  four-byte script-number limit and oversized-operand readings
  of round 83, the key-form reading of round 58 and the fork
  budget of round 88, as already modelled in this repo's
  verifier.
- This repo's own verifier (round 103) — reproduced against it
  directly (the 13 forms above verified as included before the
  fix).
