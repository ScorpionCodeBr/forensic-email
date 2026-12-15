# Research Round 125 — 2026-12-15 — Both Branches Fail Past the Budget (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 123 read the last fork site past the
budget by abstracting an undecided conditional: forget both
stacks and follow the code after the matching OP_ENDIF. Auditing
that abstraction against what it steps over found the dual gap:
it widens every execution that reaches the OP_ENDIF, but claims
nothing when no execution reaches it.

## The conditional no execution survives

Within the fork budget, an undecided conditional whose branches
both fail already claims — each fork executes one branch and
fails there. Past the budget, the abstraction scan stepped over
the branch bytes unread, so `OP_IF OP_RETURN OP_ELSE 0xBA
OP_ENDIF` on an undecided element claimed nothing, although the
conditional fails whichever way the tested element falls. The
either-way argument is the same as round 81's: a later non-DER
slot is either reached and refused by the encoding check, or
unreached because an earlier signature failed to match, leaving
the false result to run code that necessarily fails — here at
the conditional itself, in both parities.

The reading is per segment parity. The segments between the
conditional's own OP_ELSEs alternate between the taken and the
not-taken execution, because a repeated OP_ELSE toggles the
level (round 81): `OP_IF OP_1 OP_ELSE 0xBA OP_ELSE OP_RETURN
OP_ENDIF` fails taken (third segment) and not-taken (second).
An executed-failure or undefined opcode at the conditional's
own level fails its parity, because every opcode before it in
the segment either fails first or lets execution reach it, and
no opcode skips the next. A failure opcode inside a nested
conditional is not at this level — the nested test may spare
it — and a pushed failure byte is data; the scan already steps
over push payloads and counts nesting, so both stay unread,
as does a surviving segment or a conditional with no OP_ELSE
at all, whose not-taken execution is empty.

Reproduced this round against the round-124 code, with honest
Merkle branches at pinned mainnet height 900,030: all 8
rejecting forms in the new test (OP_RETURN / 0xBA arms, the
OP_NOTIF form, a repeated OP_ELSE, a failure after a closed
nested conditional, affine and bounded tested elements, a
digest tested element, and the reserved forms in both arms)
verified as included before the fix and now reject on both
anchor paths where BIP 66 is enforced (pinned mainnet from
363,725, pinned Signet at every height), and `embed_anchor`
refuses to construct them. Each target is also pinned directly
on the simulation with no fork budget at all.

The new test's boundaries check the reading does not overclaim:
a surviving segment, no OP_ELSE, a pushed failure byte, a
failure only inside a nested undecided conditional, a
repeated-OP_ELSE form whose not-taken segment survives, a
strict-DER second slot, a necessarily unexecuted branch, and
the pre-activation and unpinned forms still verify.

## What changed

- `_false_result_fails`: round 123's abstraction scan records,
  per segment parity, an executed-failure or undefined opcode
  at the conditional's own level, and claims when both
  parities fail. Both anchor paths inherit it (scriptSig, and
  the nested P2WSH witnessScript through round 72), and
  `embed_anchor` refuses to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-125 passage;
  proof-of-concept README test count (228 → 229).
- Tests 228 → **229/229**, demo clean.

## Honest limits

The reading is exactly as wide as the segment scan: a branch
that necessarily fails for a stack reason — an underflow every
entry stack suffers, a verifying opcode on a known false —
still claims nothing past the budget unless a failure opcode
sits at the conditional's own level, because the abstraction
forgets the stacks the branch would have run on. The era gate
is unchanged, so unpinned and pre-activation forms stay
placeholders — before BIP 66 the non-DER slot could match, the
result could be true, and the conditional is never the false
case's problem. None of this touches the legacy answer: mail
issued outside the protocol still carries nothing in its
artifacts showing the operator did not fabricate it.

## Sources

- BIP 66 (Strict DER signatures), Specification: every
  signature passed to OP_CHECKSIG, OP_CHECKSIGVERIFY,
  OP_CHECKMULTISIG or OP_CHECKMULTISIGVERIFY to which ECDSA
  verification is applied must be strict DER; a signature
  failing the encoding check fails the entire script
  immediately (bitcoin.org/bip/66, consulted 2026-12-14, via
  rounds 74–124).
- Conditional execution in the script interpreter: OP_IF /
  OP_NOTIF push a level on the execution stack, OP_ELSE toggles
  the top level, OP_ENDIF pops it, and opcodes execute only
  when every level is true (script interpreter references,
  consulted 2026-12-13, via rounds 46/81).
- This repo's own verifier (round 124) — reproduced against
  it directly (the 8 forms above verified as included
  before the fix).
