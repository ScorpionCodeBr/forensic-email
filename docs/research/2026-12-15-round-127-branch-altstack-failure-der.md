# Research Round 127 — 2026-12-15 — Branch Altstack Failure Past the Budget (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 126's parity scan followed the known
constants a segment pushes on the main stack, over an unknown
base, carried across that parity's repeated-OP_ELSE segments.
But `OP_TOALTSTACK` dropped the known top and
`OP_FROMALTSTACK` returned an unknown element, so a segment
that parks a known constant and verifies it on return still
claimed nothing past the fork budget.

## The parked constant that comes back known

`OP_IF OP_0 OP_TOALTSTACK OP_FROMALTSTACK OP_VERIFY OP_ELSE
OP_0 OP_TOALTSTACK OP_FROMALTSTACK OP_VERIFY OP_ENDIF` on an
undecided element fails whichever way the tested element
falls, exactly as `OP_0 OP_VERIFY` in both branches does —
the altstack is a plain LIFO move, it does not launder a
known false into an unknown element. Round 126's scan read
the returned element as unknown, so the form claimed nothing
past the budget although the same conditional within the
budget already claimed (each fork executes one branch and
fails there).

Each parity now carries a local altstack the same way it
carries its local main stack: known constants and unknown
elements over an unknown alt base, kept across that parity's
repeated-OP_ELSE segments — the altstack that execution
actually keeps, skipping the other parity's segments — so a
0 parked in the taken parity's first segment is what its
third segment verifies on return. `OP_TOALTSTACK` parks the
known top (or an unknown element pulled from the main base,
underflowing there if that base is empty, the failure the
reading claims either way); `OP_FROMALTSTACK` returns the
parked element, or an unknown element from the alt base
when nothing was parked. Two parked elements return in LIFO
order, a parked 1 still fails against a pushed 2 under
`OP_NUMEQUALVERIFY`, and an intervening passing verifier
does not disturb the parked element.

The resets stay widenings: a nested conditional forgets
both known suffixes to their bases at its `OP_ENDIF` (its
body may move elements between the stacks unread), and an
unmodelled opcode does the same, while opcodes that never
touch the altstack — `OP_IFDUP`, `OP_PICK` / `OP_ROLL`, the
numeric and signature consumers — keep the parked suffix.
So an element returned from the unknown alt base verified
in both branches, a known false parked and never returned,
a known false parked before a nested conditional resets it
away, a failure only inside a nested undecided conditional,
a parked known true, or a surviving segment still claim
nothing there.

Reproduced this round against the round-126 code, with honest
Merkle branches at pinned mainnet height 900,030: all 8
rejecting forms in the new test (the parked-false verifier
in both arms, the NOTIF form, the repeated-OP_ELSE carry,
two parked elements returning in LIFO order, a parked 1
against a pushed 2, an intervening passing verifier, and
the affine and digest tested elements) verified as included
before the fix and now reject on both anchor paths where
BIP 66 is enforced (pinned mainnet from 363,725, pinned
Signet at every height), and `embed_anchor` refuses to
construct them. Each target is also pinned directly on the
simulation with no fork budget at all.

The new test's boundaries check the reading does not
overclaim: a parked known true, an element returned from
the unknown alt base, a parked element never returned, a
parked element a nested conditional resets away, a failure
only inside a nested undecided conditional, a
repeated-OP_ELSE form whose not-taken segment survives,
known-true parked verifiers in both arms, a strict-DER
second slot, a necessarily unexecuted branch, and the
pre-activation and unpinned forms still verify.

## What changed

- `_conditional_segment_parity_fails`: each parity now also
  carries a local altstack over its unknown base, across
  its repeated-OP_ELSE segments; `OP_TOALTSTACK` /
  `OP_FROMALTSTACK` move the known top between the two
  local stacks, a nested conditional and an unmodelled
  opcode reset both suffixes, and either local stack past
  the 1,000-element limit fails its parity. Both anchor
  paths inherit it (scriptSig, and the nested P2WSH
  witnessScript through round 72), and `embed_anchor`
  refuses to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-127 passage;
  proof-of-concept README test count (230 → 231).
- Tests 230 → **231/231**, demo clean.

## Honest limits

The local reading is exactly as wide as its model: a branch
whose necessary failure depends on the entry stacks below
the segment's own pushes — an underflow only some entry
stacks suffer, a verifier on an element the segment did not
push or cannot evaluate, a multisig consumer's layout, the
unmodelled multi-element stack moves (`OP_2DUP`, `OP_3DUP`,
`OP_2OVER`, `OP_2ROT`, `OP_2SWAP`) — still claims nothing
past the budget, because the unknown bases widen every such
execution. The era gate is unchanged, so unpinned and
pre-activation forms stay placeholders — before BIP 66 the
non-DER slot could match, the result could be true, and the
conditional is never the false case's problem. None of this
touches the legacy answer: mail issued outside the protocol
still carries nothing in its artifacts showing the operator
did not fabricate it.

## Sources

- BIP 66 (Strict DER signatures), Specification: every
  signature passed to OP_CHECKSIG, OP_CHECKSIGVERIFY,
  OP_CHECKMULTISIG or OP_CHECKMULTISIGVERIFY to which ECDSA
  verification is applied must be strict DER; a signature
  failing the encoding check fails the entire script
  immediately (bitcoin.org/bip/66, consulted 2026-12-14, via
  rounds 74–126).
- Conditional execution and the altstack in the script
  interpreter: OP_IF / OP_NOTIF push a level on the
  execution stack, OP_ELSE toggles the top level, OP_ENDIF
  pops it, opcodes execute only when every level is true,
  and OP_TOALTSTACK / OP_FROMALTSTACK move the top element
  between the main and alt stacks (script interpreter
  references, consulted 2026-12-13, via rounds 46/81).
- This repo's own verifier (round 126) — reproduced against
  it directly (the 8 forms above verified as included
  before the fix).
