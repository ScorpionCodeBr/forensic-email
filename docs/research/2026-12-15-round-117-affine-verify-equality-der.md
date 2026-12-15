# Research Round 117 — 2026-12-15 — Affine Verify/Equality (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 116 read unknown bytes as a numeric
operand; an affine depth form as a verifier or equality operand
was still unread.

## A verifier on an affine form was unread

`OP_VERIFY` on an affine form that can be zero (the base itself,
the base minus one, its negation) claimed nothing, and so did
`OP_EQUAL` / `OP_EQUALVERIFY` of an affine form against a
constant some base makes equal and another does not. Yet each is
exactly the round-84 undecided verifier the simulation already
follows everywhere else — a placeholder top, a possibly-zero
bounded element: it either fails at that opcode, the failure the
reading claims either way, or passes and the following code is
followed, with `OP_EQUAL` leaving a canonical unknown result
(`b"\x01"` or `b""`). Assuming it passes only widens the
executions followed, so a later necessary failure of the false
case still claims either way.

A constant no base makes byte-equal is decided the other way.
The affine element's encoding is minimal (a depth push or an
arithmetic result, at most five bytes in a surviving execution),
so a non-minimal constant (negative zero, a padded 1), a longer
constant, or a minimal constant whose value the form's equation
names for no non-negative base (a doubled form against an odd
constant, a negated form against a positive one, a depth
against -1) is a known false equality: `OP_EQUALVERIFY` on it
fails necessarily and `OP_EQUAL` leaves a known false. On a
concrete stack the known-stack reading already rejects those, so
the new test pins that half of the reading directly on the
unknown-base simulation.

Reproduced this round against the round-116 code, with honest
Merkle branches at pinned mainnet height 900,030: all 11
rejecting forms in the new test (an affine `OP_VERIFY` in four
shapes, then the false result verified; equality against a
constant some base makes equal, verified, dropped or verified
again before the result) verified as included before the fix
and now reject on both anchor paths where BIP 66 is enforced
(pinned mainnet from 363,725, pinned Signet at every height),
and `embed_anchor` refuses to construct them. Nine older tests'
boundary forms were the affine verify/equality itself followed
by the result verifier; each now uses the surviving variant
(the result dropped, a known true verified; one equality
constant moved to a value some base satisfies).

The new test's boundaries check the reading does not overclaim:
an affine verify or equality the false case survives (a known
true verified after the result is dropped, a known-false
equality dropped the same way), a strict-DER second slot, a
necessarily unexecuted branch, the pre-activation form and the
unpinned form still verify.

## What changed

- `_false_result_fails`: `OP_VERIFY` no longer returns unread on
  a possibly-zero affine form — it is assumed to pass like every
  other undecided verifier; the affine-against-constant early
  return in `OP_EQUAL` / `OP_EQUALVERIFY` is removed and
  `_equal_unknown` decides it (undecided exactly when the
  constant is a minimal encoding of a value the form's equation
  names for some non-negative base, known false otherwise).
  Both anchor paths inherit it (scriptSig, and the nested P2WSH
  witnessScript through round 72), and `embed_anchor` refuses
  to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-117 passage;
  proof-of-concept README test count (220 → 221).
- Tests 220 → **221/221**, demo clean.

## Honest limits

Assuming an undecided verifier passes forgets what passing
implies about the base (an equality that held pins it), so
later readings stay wider than the truth — sound, never
narrower. The era gate is unchanged, so unpinned and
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
  rounds 74–116).
- This repo's own verifier (round 116) — reproduced against
  it directly (the 11 forms above verified as included
  before the fix).
