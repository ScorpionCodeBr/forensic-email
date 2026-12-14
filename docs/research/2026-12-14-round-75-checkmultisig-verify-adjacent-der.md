# Research Round 75 — 2026-12-14 — CHECKMULTISIG + OP_VERIFY Adjacent Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 74 extended round 65's strict-DER
reading to every slot of a known-count `OP_CHECKMULTISIGVERIFY`
form, and recorded one adjacent form as deliberately open: plain
`OP_CHECKMULTISIG` immediately followed by `OP_VERIFY`. This
round closes that form.

## Adjacency is decidable

The plain form alone keeps round 65's first-slot reading: its
false result can be negated, so a later non-DER slot may never be
encoding-checked and the script can still succeed. But when the
very next opcode is `OP_VERIFY`, that escape closes. The next
byte after a necessarily-executed `OP_CHECKMULTISIG` is its next
opcode, necessarily executed in the same branch, and it consumes
exactly the form's result. For a known non-empty non-DER
signature in a later slot, both branches fail where BIP 66 is
enforced (round 65's gate: pinned mainnet from 363,725, pinned
Signet at every height):

- reached — every earlier signature matched a key, so ECDSA
  verification is applied to this slot and the encoding check
  refuses it;
- never reached — an earlier signature failed to match the
  remaining keys, so the form's result is false and the
  immediately following `OP_VERIFY` refuses that false result.

Reproduced this round against the round-74 code, with honest
Merkle branches at pinned mainnet height 900,030: a 2-of-2 plain
form followed by `OP_VERIFY` whose last slot carried a padded-r
signature verified as included. The same form inside a
hash-matching nested P2WSH witnessScript is covered through
round 72's execution reading.

Boundaries kept deliberate. The plain form alone, and the plain
form negated before `OP_VERIFY` (`OP_NOT OP_VERIFY` succeeds
exactly when the earlier signature fails and the later slot is
never checked), still verify. Before activation and unpinned,
the lax parser may still read the encoding and the form stays a
placeholder. The empty signature stays exempt and a known false.
A strict-DER later slot, and the form inside a necessarily
unexecuted branch, still verify.

Forms that consume the result through other opcode sequences
(double negation, conditional consumption, stack shuffling
before a later `OP_VERIFY`) stay open deliberately: this reading
tracks only immediate adjacency, which is decidable from the next
byte alone, rather than guessing at data flow.

## What changed

- `_script_sig_limit_violation` reads the byte after a plain
  `OP_CHECKMULTISIG` and passes `followed_by_verify` to
  `_known_stack_step`, which then strict-DER-checks every
  required signature slot where `dersig_enforced`, exactly as
  round 74 does for the VERIFY form. Both anchor paths inherit
  it (scriptSig, and the nested P2WSH witnessScript through
  round 72), and `embed_anchor` refuses to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-75 passage and
  test count; proof-of-concept README passage and count.
- Tests 178 → **179/179**, demo clean.

## Honest limits

The plain form's later slots under any other consumer, and any
multisig whose counts are unknown, stay unread for encoding; the
era gate is unchanged, so unpinned and pre-activation forms stay
placeholders. None of this touches the legacy answer: mail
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
  (bitcoin.org/bip/66, consulted 2026-12-14, via round 74).
- This repo's own verifier (round 74) — reproduced against it
  directly (the form above verified as included before the
  fix).
