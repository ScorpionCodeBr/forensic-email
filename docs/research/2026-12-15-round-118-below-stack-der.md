# Research Round 118 — 2026-12-15 — Below-Stack Consumer (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 117 read a verifier or equality on an
affine depth form; a consumer reaching below the simulated stack
was still unread, the simulation's own stated honest limit.

## Reaching below the simulated stack was unread

The false-result simulation seeds its stack with the plain
`OP_CHECKMULTISIG` result alone, so any consumer needing more
elements than the simulation holds claimed nothing: a stack move
(`OP_SWAP` or `OP_2DUP` on the bare result), `OP_VERIFY`,
`OP_IF` / `OP_NOTIF` or `OP_IFDUP` on what lay below, equality,
numeric, `OP_WITHIN` or hash operands from below, a signature
check or multisig slot below the form, a known `OP_PICK` /
`OP_ROLL` index naming an element below, or an
`OP_FROMALTSTACK` into the alt stack below the simulation.

Yet the elements below are unknown bytes, and the either-way
argument already covers them: either they are not there and the
opcode underflows — the failure the reading claims either way —
or the opcode runs on those unknown bytes. So each such consumer
now materializes the missing elements as unknown-byte
placeholders at the bottom of the simulated stack (or alt stack)
and is followed on them, exactly as round 112's pick landing
below already brought one up. Materializing k main-stack
elements shrinks the unknown base the affine depth forms name by
k, so every affine form already on either stack is rewritten
against the smaller base — its offset grows by the coefficient's
magnitude times k, round 112's roll-below rewrite generalized —
and a later `OP_DEPTH` names the same value it would have named
without the materialization. A known pick/roll index reaching
below materializes the elements it names; an index past the 998
elements that can lie below it under the 1,000-element stack
limit fails at the opcode itself. A multisig consumer whose
counts are simulated materializes its dummy, signature and key
slots below the same way; a count itself below the simulated
stack stays unread, since forking it would spend the fork budget
on a layout the simulation does not hold.

Reproduced this round against the round-117 code, with honest
Merkle branches at pinned mainnet height 900,030 and one element
below the form so concrete execution survives each suffix: all 17
rejecting forms in the new test (swap and 2dup reaching below;
the result saved to the alt stack while a verify, conditional,
equality, add, within, unary, hash, signature check, multisig
dummy slot, ifdup, size or toaltstack runs on what lay below;
fromaltstack into the alt below; pick and roll naming the
element below) verified as included before the fix and now
reject on both anchor paths where BIP 66 is enforced (pinned
mainnet from 363,725, pinned Signet at every height), and
`embed_anchor` refuses to construct them. Two older tests'
boundary forms reached below the simulated stack (`OP_2DUP
OP_VERIFY OP_VERIFY`; a depth signature count whose consumer's
dummy slot lay below, verified after it); each now uses the
surviving variant (the copies dropped; the consumer's result
dropped). The affine rewrite is pinned directly on the
simulation: base − 1 materialized past one element by `OP_ROT`
is at least 0 in the materialized reading, so equality against
−1 is a known false, while equality against 0 stays undecided
and the false case survives it; a known index of 999 fails at
`OP_PICK` itself.

The new test's boundaries check the reading does not overclaim:
a below-stack consumer the false case survives (swap verifies
the element below and leaves the result unverified), a multisig
count itself below the simulated stack, a strict-DER second
slot, a necessarily unexecuted branch, the pre-activation form
and the unpinned form still verify.

## What changed

- `_false_result_fails`: a `_materialize` helper brings unknown
  elements from below the simulated main and alt stacks into the
  simulation, rewriting affine forms against the shrunk base;
  the conditional, verify, unary, equality, binary, within,
  hash, stack-move, pick/roll, signature-check and multisig-slot
  consumers materialize instead of returning unread. Both anchor
  paths inherit it (scriptSig, and the nested P2WSH
  witnessScript through round 72), and `embed_anchor` refuses to
  construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-118 passage;
  proof-of-concept README test count (221 → 222).
- Tests 221 → **222/222**, demo clean.

## Honest limits

Materialized elements are unknown bytes, the widest reading, so
claims read off them stay sound but can miss failures a narrower
reading of what actually lay below would catch; a multisig count
below the simulated stack remains unread for the fork-budget
reason above. The era gate is unchanged, so unpinned and
pre-activation forms stay placeholders. None of this touches the
legacy answer: mail issued outside the protocol still carries
nothing in its artifacts showing the operator did not fabricate
it.

## Sources

- BIP 66 (Strict DER signatures), Specification: every
  signature passed to OP_CHECKSIG, OP_CHECKSIGVERIFY,
  OP_CHECKMULTISIG or OP_CHECKMULTISIGVERIFY to which ECDSA
  verification is applied must be strict DER; a signature
  failing the encoding check fails the entire script
  immediately (bitcoin.org/bip/66, consulted 2026-12-14, via
  rounds 74–117).
- This repo's own verifier (round 117) — reproduced against
  it directly (the 17 forms above verified as included
  before the fix).
