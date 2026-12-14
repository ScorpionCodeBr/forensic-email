# Research Round 97 — 2026-12-14 — Depth-Element Hash and OP_SIZE Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 96 read `OP_WITHIN` over a depth
element and named hash and size consumers of one as still unread.
This round reads both; `OP_NEGATE` of a depth element stays
unread.

## A depth element's digest is unknown bytes; its size forks exactly

A depth element is `("depth", offset)`: its value is the unknown
base below the simulated stack plus the offset at the push
(round 82), and the 1,000-element combined stack limit bounds
the value, so its minimal script-number encoding is at most two
bytes whatever the base (round 92). Two consumers follow:

- **Hash.** Every hash opcode on a depth element always runs —
  the encoding is far below the 520-byte element limit — and
  leaves a digest the simulation cannot know, unknown bytes
  exactly as a canonical unknown result's digest already was
  (round 85). Dropped, or verified on assumed passing (round
  84's placeholder reading), before a later opcode that
  necessarily fails the false case, it claims either way: the
  false case fails at the placeholder verifier or at the later
  opcode. `OP_SIZE` of unknown bytes pushes unknown bytes the
  same way, so sizing a digest is followed too — as unknown
  bytes, not as its exact 20/32 length.
- **OP_SIZE.** The size is forked over the sizes the minimal
  encoding can have. The value is the unknown base (never
  negative) plus the offset, bounded by the stack limit, so
  the encoding is 0 bytes only at value 0, 1 byte at 1..127
  and 2 bytes at 128..1000: size 0, 1 or 2 at offset 0 as the
  base decides, 1 or 2 at offset 1..127, known 2 at offset
  >= 128. The fork ranges over every assignment of the
  undecided cases under the round-88 budget and claims only
  when every fork necessarily fails the false case; forking
  the true and false cases independently only widens the
  assignments read, since the shared base can only narrow
  them, so the claim stays sound.

So a plain form whose later slot carries a non-DER signature,
followed by such a consumer that necessarily fails the false
case (round 83: the true case need not succeed), rejects where
BIP 66 is enforced — reached, the encoding check refuses the
slot; unreached, the false result meets a consumer that
necessarily fails. As in rounds 92–96, the gap was only
observable where exact stack tracking is lost, so the
reproducing forms put the consumer inside a conditional testing
a canonical unknown result, whose other branch returns
(round 88's fork), where the false-result simulation is the
only reading. Reproduced this round against the round-96 code,
with honest Merkle branches at pinned mainnet height 900,030:
`OP_NOT` of the size, size `OP_NUMEQUALVERIFY` 3 at offset 1
and at offset 0, size of the size, size `OP_EQUALVERIFY` 3,
negated size, and every hash opcode's digest dropped, verified
or sized before the false result — all verified as included.
They now reject on both anchor paths where BIP 66 is enforced
(pinned mainnet from 363,725, pinned Signet at every height),
and `embed_anchor` refuses to construct them.

Boundaries kept deliberate. A size some base makes 2 under
`OP_NUMEQUALVERIFY` with nothing after it failing the false
case, a digest of a depth element as a signature (it may be
strict DER and may verify), `OP_NEGATE` of a depth element, a
strict-DER second slot, a necessarily unexecuted branch, the
pre-activation form and the unpinned form still verify.

## What changed

- `_false_result_fails` reads a hash opcode on a depth element
  (digest as unknown bytes), `OP_SIZE` of a depth element
  (forked over the possible encoding sizes under the round-88
  budget) and `OP_SIZE` of unknown bytes (unknown bytes). Both
  anchor paths inherit it (scriptSig, and the nested P2WSH
  witnessScript through round 72), and `embed_anchor` refuses
  to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-97 passage;
  proof-of-concept README passage and test count (200 → 201).
- Tests 200 → **201/201**, demo clean.

## Honest limits

A multisig consumer whose count is unknown bytes, a depth count
whose offset leaves a legal value for some base, the exact
length of a depth element's digest, `OP_NEGATE` of a depth
element, and a conditional closing one opened before the form
stay unread for encoding; the era gate is unchanged, so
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
  rounds 74–96).
- The depth-element reading of round 82, the two-byte encoding
  bound of round 92, the canonical unknown result's digest of
  round 85, and the fork budget of round 88 as already modelled
  in this repo's verifier.
- This repo's own verifier (round 96) — reproduced against it
  directly (the forms above verified as included before the
  fix).
