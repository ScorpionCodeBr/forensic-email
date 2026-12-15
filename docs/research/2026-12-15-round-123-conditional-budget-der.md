# Research Round 123 — 2026-12-15 — Conditional Budget Abstraction (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 122 read the remaining
non-conditional fork sites past the budget by restart, but an
undecided conditional past the budget still claimed nothing,
round 122's stated honest limit.

## The undecided conditional read by branch abstraction past the budget

A conditional testing an element of undecided truthiness — a
canonical unknown result, unknown bytes or a digest, a bounded
element that can be zero, an affine form that can be zero —
forked the simulation over both branches (round 88), and six
budget spenders left no budget for it: the reading claimed
nothing, even where the code after the matching OP_ENDIF
failed unconditionally. Neither branch can be followed for
the other, but a branch's only effects are on the main and
alt stacks, so following neither is sound by abstraction:
the conditional either fails inside a branch — an underflow
the materialized element stands for, a failure only the taken
branch reaches — the failure the reading claims either way,
or it reaches its matching OP_ENDIF with some two stacks.
Forgetting both simulated stacks into their unknown bases
widens every execution that reaches the code after it
(round 118's materialized elements are unknown bytes,
round 82's depth base an unknown non-negative, a result saved
on the alt stack forgotten with the rest), and that code is
then followed as usual. The scan for the matching OP_ENDIF
steps over push payloads, so a pushed OP_ENDIF byte closes
nothing, and counts nested conditionals without following
them. A conditional with no matching OP_ENDIF, or a truncated
push inside it, still claims nothing here (the unbalanced
form is judged by round 47's check). Where the fork fits the
remaining budget it still runs, keeping its narrower reading.

Reproduced this round against the round-122 code, with honest
Merkle branches at pinned mainnet height 900,030: all 8
rejecting forms in the new test (a canonical, affine, bounded,
digest and unknown-bytes element under OP_IF, a canonical
element under OP_NOTIF, a nested conditional with a pushed
OP_ENDIF byte inside, and a branch touching the alt stack —
each after six budget spenders, with an unconditional failure
after the OP_ENDIF) verified as included before the fix and
now reject on both anchor paths where BIP 66 is enforced
(pinned mainnet from 363,725, pinned Signet at every height),
and `embed_anchor` refuses to construct them. The widening is
pinned directly on the simulation: each abstraction claims
with no fork budget at all; a depth element saved to the alt
stack before the conditional is forgotten with it, so numeric
equality against 0 after the OP_ENDIF stays undecided and the
false case survives it; and a conditional with no matching
OP_ENDIF, or a truncated push inside it, claims nothing here.

The new test's boundaries check the reading does not
overclaim: a conditional abstraction the false case survives
(a known true verified after it, or the saved result restored
— the alt stack is forgotten, so the restore reads unknown
bytes and is assumed to pass), a strict-DER second slot, a
necessarily unexecuted branch, and the pre-activation and
unpinned forms still verify.

## What changed

- `_false_result_fails`: an undecided conditional past the
  fork budget is read by branch abstraction — scan to the
  matching OP_ENDIF (push payloads stepped over, nesting
  counted), forget both simulated stacks into their unknown
  bases, follow the code after it — instead of claiming
  nothing. Both anchor paths inherit it (scriptSig, and the
  nested P2WSH witnessScript through round 72), and
  `embed_anchor` refuses to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-123 passage;
  proof-of-concept README test count (226 → 227).
- Tests 226 → **227/227**, demo clean.

## Honest limits

The abstraction widens more than any earlier restart: both
stacks are forgotten whole, including a false result saved on
the alt stack before the conditional, so a later restore of
that result reads unknown bytes and claims read off it are
lost; it runs only where the fork would not fit, so that loss
is confined to readings that previously claimed nothing. A
conditional with no matching OP_ENDIF, or a truncated push
inside it, still claims nothing in this reading. The era gate
is unchanged, so unpinned and pre-activation forms stay
placeholders. None of this touches the legacy answer: mail
issued outside the protocol still carries nothing in its
artifacts showing the operator did not fabricate it.

## Sources

- BIP 66 (Strict DER signatures), Specification: every
  signature passed to OP_CHECKSIG, OP_CHECKSIGVERIFY,
  OP_CHECKMULTISIG or OP_CHECKMULTISIGVERIFY to which ECDSA
  verification is applied must be strict DER; a signature
  failing the encoding check fails the entire script
  immediately (bitcoin.org/bip/66, consulted 2026-12-14, via
  rounds 74–122).
- This repo's own verifier (round 122) — reproduced against
  it directly (the 8 forms above verified as included
  before the fix).
