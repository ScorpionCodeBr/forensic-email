# Research Round 95 — 2026-12-14 — Depth-Element Binary Consumer Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 94 read a unary numeric consumer of a
depth element and named a binary numeric consumer of one as still
unread. This round reads it where the offset alone decides; forms
whose value depends on the unknown base in a way this simulation
does not follow stay unread.

## A depth element's binary readings are exact where the offset decides

A depth element is `("depth", offset)`: its value is the unknown
base below the simulated stack plus the offset at the push
(round 82), the base is never negative, and every depth element
shares the same base. That decides most binary numeric consumers:

- `OP_ADD` of a constant, and `OP_SUB` of a constant from a depth
  element, shift the offset — only while the result stays a depth
  form at offset 0..1000, keeping the two-byte script-number
  encoding round 92's slot reading relies on. Adding 20 to a depth
  at offset 1, for example, puts it past the 20-key limit as a
  multisig key count (round 93).
- `OP_SUB` of one depth element from another cancels the shared
  base and leaves the known offset difference (offset 1 minus
  offset 2 is −1, whose `OP_NOT` is a known false).
- A comparison (`OP_NUMEQUAL`, `OP_NUMNOTEQUAL`, `OP_LESSTHAN`,
  `OP_GREATERTHAN`, `OP_LESSTHANOREQUAL`, `OP_GREATERTHANOREQUAL`)
  against a constant or a canonical unknown result (0 or 1) is
  known where the offset puts the depth element past it — a depth
  at offset 1 is necessarily ≥ 1 and ≠ 0, a canonical unknown
  result is necessarily < a depth at offset 2 — and canonical
  unknown otherwise. `OP_NUMEQUALVERIFY` fails outright where
  equality is impossible and is followed on assumed passing
  otherwise, like the other placeholder verifiers (round 84).
  Two depth elements compare by their offsets, the base cancelling.
- `OP_BOOLAND` / `OP_BOOLOR` follow truthiness: known at offset
  ≥ 1 (necessarily positive), undecided at offset 0, and correlated
  between two depth elements sharing the base.
- `OP_MIN` / `OP_MAX` keep whichever operand the offset decides:
  against a constant at or below the offset, the minimum is the
  constant and the maximum is the depth element; against a
  canonical unknown result the minimum is canonical unknown (0 or
  1) and the maximum at offset ≥ 1 is the depth element; between
  two depth elements, the smaller or larger offset.

So a plain form whose later slot carries a non-DER signature,
followed by such a consumer that necessarily fails the false case
(round 83: the true case need not succeed), rejects where BIP 66
is enforced — reached, the encoding check refuses the slot;
unreached, the false result meets a consumer that necessarily
fails. As in rounds 92–94, the gap was only observable where exact
stack tracking is lost, so the reproducing forms put the consumer
inside a conditional testing a canonical unknown result, whose
other branch returns (round 88's fork), where the false-result
simulation is the only reading. Reproduced this round against the
round-94 code, with honest Merkle branches at pinned mainnet
height 900,030: depth-plus-constant, depth-minus-depth, comparison,
`OP_NUMEQUALVERIFY`, `OP_MIN` / `OP_MAX`, `OP_BOOLAND`,
offset-shifted key count, offset-shifted undecided conditional,
and canonical-versus-depth consumers — all verified as included.
They now reject on both anchor paths where BIP 66 is enforced
(pinned mainnet from 363,725, pinned Signet at every height), and
`embed_anchor` refuses to construct them.

One round-82 boundary form moved: `OP_DEPTH OP_1
OP_NUMEQUALVERIFY OP_VERIFY` after the plain form now claims —
the verifier may pass, then the result verifier fails the false
case either way — so that test's still-verify form is now an
`OP_MIN` the offset does not decide.

Boundaries kept deliberate. `OP_ADD` of two depth elements (twice
the unknown base), a constant minus a depth element (a negative
value of unknown magnitude), arithmetic against a canonical
unknown result, a minimum or maximum the offset does not decide, a
depth element `OP_NUMEQUALVERIFY` a constant some base satisfies,
a strict-DER second slot, a necessarily unexecuted branch, the
pre-activation form and the unpinned form still verify.

## What changed

- `_false_result_fails` reads a binary numeric consumer of a depth
  element (offset shifts, base-cancelling subtraction, comparisons,
  truthiness, minimum/maximum where the offset decides). Both
  anchor paths inherit it (scriptSig, and the nested P2WSH
  witnessScript through round 72), and `embed_anchor` refuses to
  construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-95 passage;
  proof-of-concept README passage and test count (198 → 199).
- Tests 198 → **199/199**, demo clean.

## Honest limits

A multisig consumer whose count is unknown bytes, a depth count
whose offset leaves a legal value for some base, `OP_WITHIN`,
hash and size consumers of a depth element, `OP_NEGATE` of one,
and a conditional closing one opened before the form stay unread
for encoding; the era gate is unchanged, so unpinned and
pre-activation forms stay placeholders. None of this touches the
legacy answer: mail issued outside the protocol still carries
nothing in its artifacts showing the operator did not fabricate it.

## Sources

- BIP 66 (Strict DER signatures), Specification: every
  signature passed to OP_CHECKSIG, OP_CHECKSIGVERIFY,
  OP_CHECKMULTISIG or OP_CHECKMULTISIGVERIFY to which ECDSA
  verification is applied must be strict DER; a signature
  failing the encoding check fails the entire script
  immediately (bitcoin.org/bip/66, consulted 2026-12-14, via
  rounds 74–94).
- The depth-element reading of round 82, the canonical unknown
  result of round 85, and the 20-key multisig limit as already
  modelled in this repo's verifier (rounds 56–94).
- This repo's own verifier (round 94) — reproduced against it
  directly (the forms above verified as included before the
  fix).
