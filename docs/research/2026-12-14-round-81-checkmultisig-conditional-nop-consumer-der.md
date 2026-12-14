# Research Round 81 — 2026-12-14 — CHECKMULTISIG + Conditional / No-op Consumer Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Rounds 75–80 simulated a plain
`OP_CHECKMULTISIG` consumer as straight-line code on a known
stack seeded with the canonical result and stopped at any other
opcode, leaving a no-op or a conditional on the result open.
This round follows execution itself and closes both.

## Execution is part of the consumer

The plain form's result is canonical (`b"\x01"` / `b""`), so a
consumer is decidable exactly when both cases can be followed.
Two families escaped only because the simulation stopped early:

- The no-op forms move nothing: `OP_NOP`, `OP_CODESEPARATOR`,
  `OP_NOP1` and `OP_NOP4`..`OP_NOP10` leave both simulated
  stacks untouched, so `OP_NOP OP_VERIFY` requires truth
  exactly as the bare `OP_VERIFY` of round 75 does.
- A conditional opened on a simulated element splits the two
  cases, and each case's conditional stack is known:
  `OP_IF OP_1 OP_ELSE OP_RETURN OP_ENDIF OP_VERIFY` and
  `OP_NOTIF OP_RETURN OP_ENDIF OP_1 OP_VERIFY` succeed only in
  the true case, because the executed-failure opcode
  (`OP_RETURN`, and likewise the reserved forms of round 48)
  executes only in the false case. A verifying opcode inside a
  branch counts only for the case that executes it
  (`OP_IF OP_ELSE OP_0 OP_VERIFY OP_ENDIF OP_1 OP_VERIFY`), a
  repeated `OP_ELSE` toggles its level as the interpreter
  does, and a conditional inside a branch dead in both cases
  is still tracked for nesting while its body changes nothing
  (`OP_0 OP_IF OP_DEPTH OP_ENDIF OP_VERIFY` still reads the
  result after the dead branch).

For a known non-empty non-DER signature in a later slot, both
branches fail where BIP 66 is enforced (round 65's gate: pinned
mainnet from 363,725, pinned Signet at every height): reached,
the encoding check refuses it; never reached, an earlier
signature failed to match, the result is false, and the
consumer refuses it.

Reproduced this round against the round-80 code, with honest
Merkle branches at pinned mainnet height 900,030: 2-of-2 plain
forms with a padded-r last slot followed by `OP_NOP OP_VERIFY`,
`OP_CODESEPARATOR OP_VERIFY`, the IF/ELSE-RETURN form and the
NOTIF-RETURN form all verified as included.

Boundaries kept deliberate. Conditionals succeeding in both
cases, only in the false case, or in neither, a no-op before
the result is discarded, an `OP_ELSE` / `OP_ENDIF` closing a
conditional opened before the form, `OP_DEPTH` in the open
(the depth below is unknown), the pre-activation form and the
unpinned form still verify.

## What changed

- `_result_verified_true(script, pos)` now carries a
  conditional stack per simulated case: `OP_IF` / `OP_NOTIF`
  spend a simulated test element only in the executing case,
  `OP_ELSE` toggles, `OP_ENDIF` pops, pushes and every earlier
  consumer apply only to the executing case, an
  executed-failure opcode executing only in the false case
  proves the result true, and the no-op forms are skipped.
  `_known_stack_step` then strict-DER-checks every required
  signature slot where `dersig_enforced`, exactly as rounds
  74–80 do. Both anchor paths inherit it (scriptSig, and the
  nested P2WSH witnessScript through round 72), and
  `embed_anchor` refuses to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-81 passage;
  proof-of-concept README passage and test count.
- Tests 184 → **185/185**, demo clean.

## Honest limits

The plain form's later slots under an `OP_DEPTH` consumer or a
conditional closing one opened before the form, and any
multisig whose counts are unknown, stay unread for encoding;
the era gate is unchanged, so unpinned and pre-activation
forms stay placeholders. None of this touches the legacy
answer: mail issued outside the protocol still carries nothing
in its artifacts showing the operator did not fabricate it.

## Sources

- BIP 66 (Strict DER signatures), Specification: every
  signature passed to OP_CHECKSIG, OP_CHECKSIGVERIFY,
  OP_CHECKMULTISIG or OP_CHECKMULTISIGVERIFY to which ECDSA
  verification is applied must be strict DER; a signature
  failing the encoding check fails the entire script
  immediately, while a valid-DER signature failing
  verification can stop execution and skip further signatures
  (bitcoin.org/bip/66, consulted 2026-12-14, via rounds 74–80).
- Bitcoin Wiki, Script: OP_NOP does nothing; OP_IF / OP_NOTIF
  remove the top stack value and execute the following
  statements when it is not False / is False; OP_ELSE executes
  when the preceding OP_IF, OP_NOTIF or OP_ELSE was not
  executed; OP_ENDIF ends the block; OP_RETURN marks the
  transaction invalid; OP_CODESEPARATOR takes and leaves
  nothing on the stack (Bitcoin Wiki, consulted 2026-12-14).
- This repo's own verifier (round 80) — reproduced against it
  directly (the forms above verified as included before the
  fix).
