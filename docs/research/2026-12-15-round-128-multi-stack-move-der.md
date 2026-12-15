# Research Round 128 — 2026-12-15 — Multi-Element Stack Moves Past the Budget (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 127's parity scan reset both known
suffixes at the unmodelled multi-element stack moves
(`OP_2DUP`, `OP_3DUP`, `OP_2OVER`, `OP_2ROT`, `OP_2SWAP`), its
stated honest limit, so a segment surfacing a known false
through one still claimed nothing past the fork budget.

## The known false a permutation cannot launder

`OP_0 OP_1 OP_2DUP OP_VERIFY OP_VERIFY` in both branches of an
undecided conditional fails whichever way the tested element
falls — the duplicate pair is the same `0 1`, so the first
verifier passes on the 1 and the second fails on the 0. The
same holds for `OP_3DUP` over `0 1 2`, `OP_2OVER` copying
`0 1` over `2 3`, `OP_2SWAP` bringing `0 1` to the top of
`0 1 2 3`, and `OP_2ROT` bringing `0 1` to the top of
`0 1 2 3 4 5`. These moves are plain permutations/copies of
the top elements; they no more launder a known false into an
unknown element than the altstack move of round 127 did.
Round 127's scan reset at each of them, so all five forms
claimed nothing past the budget although the same
conditionals within the budget already claimed.

Each move is now read on the parity's local stack exactly as
the main simulation reads it, padding from the unknown base
when the segment pushed fewer elements than the move reads —
elements pulled from that base stay unknown, so a move over
unknown elements, duplicated known trues, or a known false
the segment never verifies still claims nothing. The local
stack (and its 1,000-element limit check) carries across the
parity's repeated-`OP_ELSE` segments as before, so elements
pushed in a parity's first segment can be duplicated and
verified in its third.

Reproduced this round against the round-127 code, with honest
Merkle branches at pinned mainnet height 900,030: all 9
rejecting forms in the new test (the five moves in both arms,
the NOTIF form, the repeated-OP_ELSE carry, and the affine
and digest tested elements) verified as included before the
fix and now reject on both anchor paths where BIP 66 is
enforced (pinned mainnet from 363,725, pinned Signet at
every height), and `embed_anchor` refuses to construct them.
Each target is also pinned directly on the simulation with
no fork budget at all.

The new test's boundaries check the reading does not
overclaim: duplicated known trues, a move duplicating
elements from the unknown base, a known false surfaced but
never verified, a surviving segment, a strict-DER second
slot, a necessarily unexecuted branch, and the
pre-activation and unpinned forms still verify.

## What changed

- `_conditional_segment_parity_fails`: `OP_2DUP` / `OP_3DUP` /
  `OP_2OVER` / `OP_2ROT` / `OP_2SWAP` now permute/copy the
  parity's local stack (padding unknowns from the base)
  instead of resetting both suffixes. Both anchor paths
  inherit it (scriptSig, and the nested P2WSH witnessScript
  through round 72), and `embed_anchor` refuses to
  construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-128 passage;
  proof-of-concept README test count (231 → 232).
- Tests 231 → **232/232**, demo clean.

## Honest limits

The local reading is exactly as wide as its model: a branch
whose necessary failure depends on the entry stacks below
the segment's own pushes — an underflow only some entry
stacks suffer, a verifier on an element the segment did not
push or cannot evaluate, a multisig consumer's layout —
still claims nothing past the budget, because the unknown
bases widen every such execution. The era gate is unchanged,
so unpinned and pre-activation forms stay placeholders —
before BIP 66 the non-DER slot could match, the result could
be true, and the conditional is never the false case's
problem. None of this touches the legacy answer: mail issued
outside the protocol still carries nothing in its artifacts
showing the operator did not fabricate it.

## Sources

- BIP 66 (Strict DER signatures), Specification: every
  signature passed to OP_CHECKSIG, OP_CHECKSIGVERIFY,
  OP_CHECKMULTISIG or OP_CHECKMULTISIGVERIFY to which ECDSA
  verification is applied must be strict DER; a signature
  failing the encoding check fails the entire script
  immediately (bitcoin.org/bip/66, consulted 2026-12-14, via
  rounds 74–127).
- Stack-move semantics in the script interpreter: OP_2DUP /
  OP_3DUP duplicate the top two/three elements, OP_2OVER
  copies the third and fourth to the top, OP_2ROT moves the
  fifth and sixth to the top, OP_2SWAP swaps the top two
  pairs (script interpreter references, consulted
  2026-12-13, via rounds 46/81).
- This repo's own verifier (round 127) — reproduced against
  it directly (the 9 forms above verified as included
  before the fix).
