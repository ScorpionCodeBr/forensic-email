# Research Round 82 — 2026-12-14 — CHECKMULTISIG + OP_DEPTH Consumer Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Rounds 75–81 simulated a plain
`OP_CHECKMULTISIG` consumer on a known stack seeded with the
canonical result and stopped at `OP_DEPTH`, because the depth
below the simulated stack is unknown. This round reads it.

## The unknown base is the same in both cases

The result is canonical (`b"\x01"` / `b""`), and whatever lay
below the form before it ran is still below the result,
unchanged, in both cases. So an `OP_DEPTH` after the form
pushes that unknown base plus the simulated offset at the
push, and readings exact for every base follow the consumer
through:

- discarding the depth: `OP_DEPTH OP_DROP OP_VERIFY`;
- verifying it where the offset makes it necessarily
  positive: `OP_DEPTH OP_VERIFY OP_VERIFY`, and likewise
  `OP_DEPTH OP_IFDUP OP_DROP OP_DROP OP_VERIFY` and testing
  it in a conditional (`OP_DEPTH OP_IF OP_ELSE OP_RETURN
  OP_ENDIF OP_VERIFY`, the failure opcode dead in both
  cases);
- comparing it with a depth at the same offset:
  `OP_DEPTH OP_DUP OP_EQUALVERIFY OP_VERIFY`;
- carrying it through the alt stack and discarding it.

For a known non-empty non-DER signature in a later slot, both
branches fail where BIP 66 is enforced (round 65's gate:
pinned mainnet from 363,725, pinned Signet at every height):
reached, the encoding check refuses it; never reached, an
earlier signature failed to match, the result is false, and
the consumer refuses it.

Reproduced this round against the round-81 code, with honest
Merkle branches at pinned mainnet height 900,030: 2-of-2 plain
forms with a padded-r last slot followed by the `OP_DROP`,
double-`OP_VERIFY` and `OP_EQUALVERIFY` depth consumers all
verified as included.

Boundaries kept deliberate. Comparing a depth with a constant
(some base makes them equal), reading it numerically, hashing
or sizing it, and verifying a depth taken at offset zero —
whose value the unknown base decides — claim nothing in this
reading; the exact known-stack layer still decides those
shapes where it can see the whole stack from empty. A depth
before the result is discarded, a strict-DER second slot, a
necessarily unexecuted branch, the pre-activation form and
the unpinned form still verify.

## What changed

- `_result_verified_true(script, pos)` now pushes a
  `("depth", offset)` marker for `OP_DEPTH` in each executing
  case and follows only base-exact readings of it:
  `OP_VERIFY` / `OP_IF` / `OP_NOTIF` / `OP_IFDUP` treat an
  offset ≥ 1 depth as necessarily true and claim nothing at
  offset 0; `OP_EQUAL` / `OP_EQUALVERIFY` compare two depths
  by offset and claim nothing against a constant; numeric,
  `OP_WITHIN`, hash, `OP_SIZE` and `OP_PICK` / `OP_ROLL`
  index readings of a depth claim nothing; stack moves carry
  it like any element. `_known_stack_step` then strict-DER-
  checks every required signature slot where
  `dersig_enforced`, exactly as rounds 74–81 do. Both anchor
  paths inherit it (scriptSig, and the nested P2WSH
  witnessScript through round 72), and `embed_anchor` refuses
  to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-82 passage;
  proof-of-concept README passage and test count.
- Tests 185 → **186/186**, demo clean.

## Honest limits

The plain form's later slots under a signature-checking or
timelock consumer, a conditional closing one opened before
the form, and any multisig whose counts are unknown stay
unread for encoding; the era gate is unchanged, so unpinned
and pre-activation forms stay placeholders. None of this
touches the legacy answer: mail issued outside the protocol
still carries nothing in its artifacts showing the operator
did not fabricate it.

## Sources

- BIP 66 (Strict DER signatures), Specification: every
  signature passed to OP_CHECKSIG, OP_CHECKSIGVERIFY,
  OP_CHECKMULTISIG or OP_CHECKMULTISIGVERIFY to which ECDSA
  verification is applied must be strict DER; a signature
  failing the encoding check fails the entire script
  immediately, while a valid-DER signature failing
  verification can stop execution and skip further signatures
  (bitcoin.org/bip/66, consulted 2026-12-14, via rounds
  74–81).
- Bitcoin Wiki, Script: OP_DEPTH puts the number of stack
  items onto the stack; OP_VERIFY marks the transaction
  invalid if the top stack value is not true and removes it;
  OP_EQUALVERIFY is OP_EQUAL followed by OP_VERIFY (Bitcoin
  Wiki, consulted 2026-12-14).
- This repo's own verifier (round 81) — reproduced against it
  directly (the forms above verified as included before the
  fix).
