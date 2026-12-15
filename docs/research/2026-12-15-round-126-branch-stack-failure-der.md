# Research Round 126 — 2026-12-15 — Branch Stack Failure Past the Budget (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 125 read an executed-failure or
undefined opcode in each segment parity of an undecided
conditional past the fork budget. Its stated honest limit was
the dual case: a branch that necessarily fails for a stack
reason still claimed nothing past the budget unless a failure
opcode sat at the conditional's own level.

## The branch that fails on its own constants

`OP_IF OP_0 OP_VERIFY OP_ELSE OP_0 OP_VERIFY OP_ENDIF` on an
undecided element fails whichever way the tested element
falls, exactly as `OP_IF OP_RETURN OP_ELSE OP_RETURN
OP_ENDIF` does — but round 123's abstraction stepped over
both branches unread, and round 125's parity scan recorded
only failure opcodes, so the form claimed nothing past the
budget although the same conditional within the budget
already claimed (each fork executes one branch and fails
there).

The parity scan now also follows, per segment parity, the
known constants a segment itself pushes, over an unknown
base: the empty local stack is that base alone, so resetting
to it widens, never narrows, the executions read. A parity's
local stack is carried across its repeated-OP_ELSE segments
— the stack that execution actually keeps, skipping the
other parity's segments — so `OP_IF OP_1 OP_ELSE OP_0
OP_VERIFY OP_ELSE OP_2 OP_NUMEQUALVERIFY OP_ENDIF` fails
taken (the 1 from the first segment against the third
segment's 2) and not-taken. A verifying opcode on a known
false (`OP_0 OP_VERIFY`, `OP_1 OP_2 OP_NUMEQUALVERIFY`, a
pushed negative zero verified, a digest equality that cannot
hold, `OP_WITHIN` outside its range), a known negative or
impossible `OP_PICK` / `OP_ROLL` index (negative, or at
least 999, which no stack of at most 1,000 names after the
index pops), an oversized known numeric operand, a pushed
element past the 520-byte limit, and a known-false
`OP_CHECKSIGVERIFY` each fail their parity. A known zero
under `OP_BOOLAND` (a known nonzero under `OP_BOOLOR`)
decides its result whatever the other operand is, on every
execution that reaches past it.

Anything the local reading does not model resets that
parity's known suffix to the unknown base: a nested
conditional's effect (its test element is popped, the rest
forgotten at its `OP_ENDIF`), an unknown operand, an
unmodelled opcode. That reset is the soundness hinge — the
surviving stack is some stack, and the unknown base widens
it — so a failure only inside a nested undecided
conditional, a verifier on an unknown depth element, a
pushed failure sequence (data, stepped over), a surviving
segment, or no `OP_ELSE` at all still claims nothing there.

Reproduced this round against the round-125 code, with honest
Merkle branches at pinned mainnet height 900,030: all 8
rejecting forms in the new test (known-false verifiers in
both arms, the NOTIF form, the repeated-OP_ELSE carry, a
known false after a closed nested conditional with a
negative `OP_PICK`, an oversized operand with a known-false
`OP_CHECKSIGVERIFY`, a false comparison with an impossible
digest equality, boolean consumers on known constants, and
`OP_WITHIN` with a negative `OP_ROLL`, under affine, bounded
and digest tested elements) verified as included before the
fix and now reject on both anchor paths where BIP 66 is
enforced (pinned mainnet from 363,725, pinned Signet at
every height), and `embed_anchor` refuses to construct them.
Each target is also pinned directly on the simulation with
no fork budget at all.

The new test's boundaries check the reading does not
overclaim: a surviving segment, no `OP_ELSE`, a pushed
failure sequence, a failure only inside a nested undecided
conditional, a verifier on an unknown depth element, a
repeated-OP_ELSE form whose not-taken segment survives,
known-true verifiers in both arms, a strict-DER second
slot, a necessarily unexecuted branch, and the pre-activation
and unpinned forms still verify.

## What changed

- `_conditional_segment_parity_fails` (new): round 125's
  inline abstraction scan extracted, now following each
  parity's locally pushed known constants over an unknown
  base and recording a stack failure per parity alongside
  the executed-failure and undefined opcodes. Both anchor
  paths inherit it (scriptSig, and the nested P2WSH
  witnessScript through round 72), and `embed_anchor`
  refuses to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-126 passage;
  proof-of-concept README test count (229 → 230).
- Tests 229 → **230/230**, demo clean.

## Honest limits

The local reading is exactly as wide as its model: a branch
whose necessary failure depends on the entry stack below the
segment's own pushes — an underflow only some entry stacks
suffer, a verifier on an element the segment did not push
or cannot evaluate, a multisig consumer's layout — still
claims nothing past the budget, because the unknown base
widens every such execution. The era gate is unchanged, so
unpinned and pre-activation forms stay placeholders — before
BIP 66 the non-DER slot could match, the result could be
true, and the conditional is never the false case's problem.
None of this touches the legacy answer: mail issued outside
the protocol still carries nothing in its artifacts showing
the operator did not fabricate it.

## Sources

- BIP 66 (Strict DER signatures), Specification: every
  signature passed to OP_CHECKSIG, OP_CHECKSIGVERIFY,
  OP_CHECKMULTISIG or OP_CHECKMULTISIGVERIFY to which ECDSA
  verification is applied must be strict DER; a signature
  failing the encoding check fails the entire script
  immediately (bitcoin.org/bip/66, consulted 2026-12-14, via
  rounds 74–125).
- Conditional execution in the script interpreter: OP_IF /
  OP_NOTIF push a level on the execution stack, OP_ELSE
  toggles the top level, OP_ENDIF pops it, and opcodes
  execute only when every level is true (script interpreter
  references, consulted 2026-12-13, via rounds 46/81).
- This repo's own verifier (round 125) — reproduced against
  it directly (the 8 forms above verified as included
  before the fix).
