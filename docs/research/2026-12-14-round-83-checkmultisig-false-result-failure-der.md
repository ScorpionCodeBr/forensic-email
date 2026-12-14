# Research Round 83 — 2026-12-14 — CHECKMULTISIG False-Result Failure Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Rounds 75–82 simulated a plain
`OP_CHECKMULTISIG` consumer on a known stack seeded with the
canonical result and claimed it only when the consumer succeeded
in the true case and failed in the false case. This round drops
the half of that reading the argument never needed.

## The true case never had to succeed

For a known non-empty non-DER signature in a later slot, both
branches fail where BIP 66 is enforced (round 65's gate: pinned
mainnet from 363,725, pinned Signet at every height): reached,
the encoding check refuses it; never reached, an earlier
signature failed to match and the form leaves the false result
for the following code. Nothing in that argument requires the
following code to succeed when the result is true — only that
it necessarily fail when the result is false. Rounds 75–82
recorded consumers failing on both canonical results as still
verifying ("an always-failing consumer is not read here"); that
boundary was stronger than the thesis needs, and it left
scripts no consensus node accepts verifying as included.

So the simulation now claims exactly when the false case
necessarily fails at a followed opcode, whether or not the
true case fails there too:

- failing on both canonical results: `OP_0 OP_BOOLAND
  OP_VERIFY`, `OP_2 OP_NUMEQUALVERIFY`, a non-minimal 1
  (`<0100>`) or a negative zero (`<80>`) under
  `OP_EQUALVERIFY`, `OP_WITHIN` over [2, 3) then `OP_VERIFY`,
  a hash consumer matching neither canonical digest, and a
  conditional returning in both branches (`OP_IF OP_RETURN
  OP_ELSE OP_RETURN OP_ENDIF OP_1 OP_VERIFY`);
- a true case failing first is dead, and the false case is
  followed on: `OP_NOT OP_VERIFY OP_0 OP_VERIFY` and
  `OP_NOT OP_VERIFY OP_RETURN` claim, where the bare
  `OP_NOT OP_VERIFY` — succeeding on the false result —
  still claims nothing;
- a known numeric operand past the 4-byte script-number
  limit, a known negative `OP_PICK` / `OP_ROLL` index, and a
  simulated stack alone past the 1,000-element limit fail
  the executing case the same way; a binary result past the
  4-byte limit now stays on the simulated stack for a later
  numeric opcode to refuse, instead of ending the reading.

Reproduced this round against the round-82 code, with honest
Merkle branches at pinned mainnet height 900,030: 2-of-2 plain
forms with a padded-r last slot followed by the `OP_BOOLAND`,
`OP_NUMEQUALVERIFY`, `OP_EQUALVERIFY`, `OP_WITHIN`, hash and
conditional consumers above, and by `OP_NOT OP_VERIFY` then a
failing opcode, all verified as included.

Boundaries kept deliberate. A consumer succeeding on the
false result, one reading what lay below the result, a depth
compared with a constant (the unknown base decides), a
strict-DER second slot, a necessarily unexecuted branch, the
pre-activation form and the unpinned form still verify.

## What changed

- `_result_verified_true` is renamed `_false_result_fails`
  and tracks each canonical case as alive or dead: a
  verifying opcode (`OP_VERIFY`, `OP_EQUALVERIFY`,
  `OP_NUMEQUALVERIFY`) or executed-failure opcode failing
  the false case claims, failing only the true case kills
  that case and the simulation follows the false one on;
  oversized numeric operands, negative pick/roll indices
  and an oversized simulated stack fail the executing case
  the same way. `_known_stack_step`'s flag is renamed
  `false_result_fails` and its refusal message now says the
  following code necessarily fails on the false result.
  Both anchor paths inherit it (scriptSig, and the nested
  P2WSH witnessScript through round 72), and `embed_anchor`
  refuses to construct it. The round-77/78/80/81 tests'
  both-failing forms move from still-verify to this round's
  rejecting set.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-83 passage;
  proof-of-concept README passage and test count.
- Tests 186 → **187/187**, demo clean.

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
  74–82).
- Bitcoin Wiki, Script: OP_VERIFY marks the transaction
  invalid if the top stack value is not true and removes it;
  OP_EQUALVERIFY is OP_EQUAL followed by OP_VERIFY;
  OP_NUMEQUALVERIFY is OP_NUMEQUAL followed by OP_VERIFY
  (Bitcoin Wiki, consulted 2026-12-14, via round 82).
- This repo's own verifier (round 82) — reproduced against it
  directly (the forms above verified as included before the
  fix).
