# Research Round 124 — 2026-12-15 — Undefined Opcode in the False Branch (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 123 read the last fork site past the
budget; auditing the simulation's opcode dispatch against the
whole byte space then found a fall-through: every assigned form
is followed, the disabled and OP_VERIF / OP_VERNOTIF forms are
refused by mere presence (round 46), but an undefined opcode
(0xBA and up) was followed by neither reading where only the
false result opens its branch.

## The undefined opcode only the false result reaches

Rounds 52/55 judge an undefined opcode only where execution is
known from the bytes alone — at conditional depth zero, or in a
branch a known element necessarily opens. Inside a branch whose
execution depends on the multisig result, presence proves
nothing to that check, and round 81's executed-failure reading
in `_false_result_fails` covered OP_RETURN and the reserved
forms but not these bytes, so they fell through the simulation
unread: `OP_NOTIF 0xBA OP_ENDIF OP_1` after the form claimed
nothing, although the false case necessarily executes 0xBA
there. Executed, every byte at or above 0xBA is a bad opcode in
a scriptSig or a nested P2WSH witnessScript — neither position
is a tapscript, so the OP_CHECKSIGADD (0xBA) and OP_SUCCESSx
(0xBB..0xFE) readings never apply, and 0xFF fails if executed
even in tapscript (round 52). So the either-way argument closes
exactly as it does for OP_NOTIF OP_RETURN: a later non-DER slot
is either reached and refused by the encoding check, or
unreached because an earlier signature failed to match, leaving
the false result to open the branch that executes the undefined
opcode. The simulation now reads the whole undefined range with
the executed-failure forms: executing in the false case claims,
executing only in the true case leaves that case dead, and dead
in both changes nothing.

Reproduced this round against the round-123 code, with honest
Merkle branches at pinned mainnet height 900,030: all 8
rejecting forms in the new test (OP_NOTIF 0xBA, the OP_ELSE arm
carrying 0xBB, a nested taken branch carrying 0xFF, a duplicated
result tested by OP_NOTIF over 0xFE, OP_NOTIF 0xBC with a
surviving OP_ELSE arm, a known-true branch around the false
test, the result saved across a forked undecided conditional
and then tested, and the result carried over the alt stack)
verified as included before the fix and now reject on both
anchor paths where BIP 66 is enforced (pinned mainnet from
363,725, pinned Signet at every height), and `embed_anchor`
refuses to construct them. The whole range is pinned directly
on the simulation: every byte 0xBA..0xFF claims under OP_NOTIF
and none claims under OP_IF, where only the true case opens it.

The new test's boundaries check the reading does not overclaim:
an undefined opcode only the true case opens, one dead in both
cases, one an OP_ELSE flips dead in the false case, a strict-DER
second slot, a necessarily unexecuted branch, and the
pre-activation and unpinned forms still verify.

## What changed

- `_false_result_fails`: an undefined opcode (0xBA and up) is
  read with the executed-failure forms — the false case
  executing one claims, the true case alone executing one is
  dead, dead in both claims nothing. Both anchor paths inherit
  it (scriptSig, and the nested P2WSH witnessScript through
  round 72), and `embed_anchor` refuses to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-124 passage;
  proof-of-concept README test count (227 → 228).
- Tests 227 → **228/228**, demo clean.

## Honest limits

The reading is exactly as wide as the branch tracking: an
undefined opcode in a branch the simulation cannot decide
still claims nothing there (presence inside a conditional
proves nothing to rounds 52/55 either), and the disabled and
OP_VERIF / OP_VERNOTIF forms still rely on round 46's presence
refusal rather than a simulation reading. The era gate is
unchanged, so unpinned and pre-activation forms stay
placeholders — before BIP 66 the non-DER slot could match, the
result could be true, and the branch never opens. None of this
touches the legacy answer: mail issued outside the protocol
still carries nothing in its artifacts showing the operator did
not fabricate it.

## Sources

- BIP 66 (Strict DER signatures), Specification: every
  signature passed to OP_CHECKSIG, OP_CHECKSIGVERIFY,
  OP_CHECKMULTISIG or OP_CHECKMULTISIGVERIFY to which ECDSA
  verification is applied must be strict DER; a signature
  failing the encoding check fails the entire script
  immediately (bitcoin.org/bip/66, consulted 2026-12-14, via
  rounds 74–123).
- Opcode assignments at the top of the space — OP_NOP10 0xB9,
  OP_CHECKSIGADD 0xBA (only in tapscript), 0xBB..0xFE
  unassigned outside tapscript, OP_INVALIDOPCODE 0xFF failing
  if executed; tapscript rules apply only to a taproot
  script-path leaf, never to a scriptSig (script opcode
  references and BIP 342, consulted 2026-12-13, via round 52).
- This repo's own verifier (round 123) — reproduced against
  it directly (the 8 forms above verified as included
  before the fix).
