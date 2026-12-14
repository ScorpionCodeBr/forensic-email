# Research Round 88 — 2026-12-14 — Unknown-Conditional Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 87 left a conditional testing a
canonical unknown result unread. This round closes it.

## Both branches is decidable

The consumer simulation (`_false_result_fails`) stopped at a
conditional whose test element's truthiness it cannot decide:
a canonical unknown result (`b"\x01"` or `b""`, round 85),
unknown bytes (a digest of one), or a depth element at offset
0, whose unknown base decides it (round 82). But the branch
taken is the only unknown, so the simulation now forks over
every assignment of the undecided cases (true and false case
independently) and claims exactly when every fork necessarily
fails the false case:

- **Both branches fail**: `OP_IF OP_RETURN OP_ELSE OP_RETURN
  OP_ENDIF` and the `OP_NOTIF` swap on a canonical unknown,
  both branches verifying a known false, and a digest or a
  depth-at-offset-0 element under the same conditional.
- **One branch fails, the fall-through fails the result**: a
  returning taken branch with no `OP_ELSE`, falling through to
  `OP_VERIFY` on the false result; both branches leaving a
  known true that is dropped before that `OP_VERIFY`.
- **Nested**: an unknown conditional inside a branch of
  another, every leaf returning.

A fork budget of six undecided cases caps the exploration, so
nested unknown conditionals cannot make the verifier explore
exponentially many branches; past the budget the reading
claims nothing.

Reproduced this round against the round-87 code, with honest
Merkle branches at pinned mainnet height 900,030: 2-of-2 plain
forms with a padded-r last slot, the result moved to the alt
stack, a canonical unknown result from a check on constants,
and each conditional above all verified as included.

Boundaries kept deliberate. A branch the false case may
survive (one returning branch then a known true; both
branches leaving a verified true), a strict-DER second slot,
a necessarily unexecuted branch, the pre-activation form and
the unpinned form still verify.

## What changed

- `_false_result_fails` forks on an undecided conditional
  test (canonical unknown, unknown bytes, depth at offset
  0), recursing on cloned state with a six-case budget, and
  claims exactly when every fork necessarily fails the false
  case. Both anchor paths inherit it (scriptSig, and the
  nested P2WSH witnessScript through round 72), and
  `embed_anchor` refuses to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-88 passage;
  proof-of-concept README passage and test count.
- Rounds 84–85 conditional boundary forms updated to a
  branch the false case may survive (the old form — returning
  taken branch falling through to `OP_VERIFY` on the result —
  now rejects, as above).
- Tests 191 → **192/192**, demo clean.

## Honest limits

A multisig consumer whose counts are unknown or
canonical-unknown, a depth element in a signature or key
slot, a timelock consumer, an `OP_IFDUP` on an undecided
element, and a conditional closing one opened before the
form stay unread for encoding; the era gate is unchanged, so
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
  rounds 74–87).
- Bitcoin Wiki, Script: OP_IF / OP_NOTIF pop the top element
  and execute the taken branch; OP_RETURN fails execution
  (Bitcoin Wiki, consulted 2026-12-14, via rounds 48–87).
- This repo's own verifier (round 87) — reproduced against it
  directly (the forms above verified as included before the
  fix).
