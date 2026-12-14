# Research Round 76 — 2026-12-14 — CHECKMULTISIG + Truth-Preserving Run + OP_VERIFY Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 75 closed plain `OP_CHECKMULTISIG`
immediately followed by `OP_VERIFY`, and recorded other consumers
of the result (double negation named) as deliberately open. This
round closes the adjacent unary-run consumer.

## The adjacent run is decidable

The plain form's false result escapes round 74's either-way
reading only when something downstream can turn that false into
success. The unary numeric opcodes that can sit between the form
and an `OP_VERIFY` divide cleanly by what they do to truthiness
of the canonical result (`b""` / `b"\x01"`):

- `OP_NEGATE` (0x8f), `OP_ABS` (0x90) and `OP_0NOTEQUAL` (0x92)
  preserve truthiness;
- `OP_NOT` (0x91) inverts it.

So a run of those four opcodes ending in `OP_VERIFY` succeeds
only when the multisig result is true exactly when the `OP_NOT`
count is even — round 75's immediate `OP_VERIFY` is the empty
run, and double negation is the smallest new case. Every byte of
the run is a single-byte opcode with no push payload, necessarily
executed in the same branch as the form, so the whole consumer
is decidable from the following bytes alone. For a known
non-empty non-DER signature in a later slot, both branches fail
where BIP 66 is enforced (round 65's gate: pinned mainnet from
363,725, pinned Signet at every height):

- reached — every earlier signature matched a key, so ECDSA
  verification is applied to this slot and the encoding check
  refuses it;
- never reached — an earlier signature failed to match the
  remaining keys, so the form's result is false, the run keeps
  it false, and the closing `OP_VERIFY` refuses it.

Reproduced this round against the round-75 code, with honest
Merkle branches at pinned mainnet height 900,030: 2-of-2 plain
forms with a padded-r last slot followed by `OP_NOT OP_NOT
OP_VERIFY`, `OP_0NOTEQUAL OP_VERIFY`, `OP_NEGATE OP_VERIFY` and
`OP_ABS OP_VERIFY` all verified as included.

Boundaries kept deliberate. An odd `OP_NOT` count before
`OP_VERIFY` still verifies — it inverts the false result into
the `OP_VERIFY`, exactly the escape round 75 kept. `OP_1ADD` /
`OP_1SUB` before `OP_VERIFY` still verify: they turn a false
result (0) into 1 / -1, both truthy, so the later slot may
never be encoding-checked and the script can still succeed.
The plain form alone, a strict-DER later slot, a necessarily
unexecuted branch, the pre-activation form and the unpinned
form still verify. Consumers that move the result around the
stack (duplication, altstack, conditional consumption) and a
bare result left as a witnessScript's final single-TRUE element
stay open deliberately: this reading tracks only the adjacent
unary run, decidable from the following bytes alone, rather
than guessing at data flow.

## What changed

- `_result_verified_true(script, pos)` reads the bytes after a
  plain `OP_CHECKMULTISIG`: a run of `OP_NEGATE` / `OP_ABS` /
  `OP_NOT` / `OP_0NOTEQUAL` ending in `OP_VERIFY` with an even
  `OP_NOT` count. `_script_sig_limit_violation` passes it to
  `_known_stack_step` as `result_must_be_true` (renamed from
  round 75's `followed_by_verify`, which it subsumes), which
  then strict-DER-checks every required signature slot where
  `dersig_enforced`, exactly as rounds 74-75 do. Both anchor
  paths inherit it (scriptSig, and the nested P2WSH
  witnessScript through round 72), and `embed_anchor` refuses
  to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-76 passage and
  test count; proof-of-concept README passage and count.
- Tests 179 → **180/180**, demo clean.

## Honest limits

The plain form's later slots under any other consumer, and any
multisig whose counts are unknown, stay unread for encoding;
the era gate is unchanged, so unpinned and pre-activation forms
stay placeholders. None of this touches the legacy answer: mail
issued outside the protocol still carries nothing in its
artifacts showing the operator did not fabricate it.

## Sources

- BIP 66 (Strict DER signatures), Specification: every
  signature passed to OP_CHECKSIG, OP_CHECKSIGVERIFY,
  OP_CHECKMULTISIG or OP_CHECKMULTISIGVERIFY to which ECDSA
  verification is applied must be strict DER; a signature
  failing the encoding check fails the entire script
  immediately, while a valid-DER signature failing
  verification can stop execution and skip further signatures
  (bitcoin.org/bip/66, consulted 2026-12-14, via rounds 74-75).
- This repo's own verifier (round 75) — reproduced against it
  directly (the four forms above verified as included before
  the fix).
