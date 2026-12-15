# Research Round 109 — 2026-12-15 — Outer-Conditional Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. The false-result simulation has named an
`OP_ELSE` / `OP_ENDIF` closing a conditional opened before the
form among its honest limits since round 81.

## A conditional opened before the form is already decided

The simulation claimed nothing when the code after a plain
`OP_CHECKMULTISIG` reached an `OP_ELSE` or `OP_ENDIF` with no
level opened after the form, although everything the reading
needs was already established by the caller: the form is read
only inside a branch that necessarily executed. So an `OP_ELSE`
closing that outer conditional necessarily does not execute its
branch, and an `OP_ENDIF` closing it necessarily resumes
execution — however many outer levels close or flip in turn,
which needs no count of them: an outer `OP_ELSE` is recorded as
a dead level of its own until its `OP_ENDIF` pops it or a
repeated `OP_ELSE` flips it back, exactly as the interpreter's
execution stack toggles, and an outer `OP_ENDIF` with no
recorded level simply continues. Nested conditionals inside
the dead branch are tracked above that level (their own
`OP_ELSE` flips only them, still under the dead outer level),
data pushes there are stepped over without executing — a push
holding `OP_ELSE` / `OP_ENDIF` / `OP_RETURN` bytes decides
nothing — and forks (round 88) carry the recorded outer level
like any other.

That covers a consumer after the outer `OP_ENDIF`, after a
returning outer `OP_ELSE` branch, under `OP_NOTIF`, two outer
levels closing or flipping in turn, a repeated `OP_ELSE`
flipping the outer level back to executing, a numeric
consumer, a conditional opened and closed after the form
before the outer `OP_ELSE`, a forked unknown conditional
closed before it, and the result parked on the alt stack
across the dead branch. So a plain form whose later slot
carries a non-DER signature, followed by such a consumer that
necessarily fails the false case (round 83: the true case need
not succeed), rejects where BIP 66 is enforced. Reproduced
this round against the round-108 code, with honest Merkle
branches at pinned mainnet height 900,030: all 10 rejecting
forms in the new test verified as included before the fix and
now reject on both anchor paths where BIP 66 is enforced
(pinned mainnet from 363,725, pinned Signet at every height),
and `embed_anchor` refuses to construct them.

The new test's boundaries check the reading itself, not just
its presence: a consumer only in the dead `OP_ELSE` branch,
the false result dropped after the outer `OP_ENDIF`, a
consumer the false case survives (`OP_NOT OP_VERIFY`) after
it, a form in a necessarily unexecuted branch, a strict-DER
second slot, the pre-activation form and the unpinned form
still verify. No older boundary form needed updating.

## What changed

- `_false_result_fails` reads an `OP_ELSE` / `OP_ENDIF` with
  no level opened after the form as closing a conditional
  opened before it: the outer `OP_ELSE` records a dead level
  (flipped back by a repeated `OP_ELSE`, popped by its
  `OP_ENDIF`), the outer `OP_ENDIF` resumes execution. Both
  anchor paths inherit it (scriptSig, and the nested P2WSH
  witnessScript through round 72), and `embed_anchor` refuses
  to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-109 passage;
  proof-of-concept README test count (212 → 213).
- Tests 212 → **213/213**, demo clean.

## Honest limits

Arithmetic crossing zero in either direction, a multisig
consumer whose count is unknown bytes, and an affine count or
index whose range crosses the legal values stay unread for
encoding; the era gate is unchanged, so unpinned and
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
  rounds 74–108).
- The conditional tracking of round 81, the either-way
  argument of round 83 and the fork budget of round 88, as
  already modelled in this repo's verifier.
- This repo's own verifier (round 108) — reproduced against
  it directly (the 10 forms above verified as included before
  the fix).
