# Research Round 114 — 2026-12-15 — False-Case-Only Forks (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 111 made the conditional, count and
index forks fork only the false case; the three older fork sites
still forked both.

## The budget was spent on a case the claim never needed

Round 83 established that the strict-DER reading claims exactly
when the false canonical result necessarily fails — the true
case's behaviour is never needed. Round 111 applied that to the
unknown-conditional, crossing-count and (round 112) crossing-index
forks. But three fork sites still forked both canonical cases and
charged the round-88 budget once per undecided case: `OP_IFDUP`
on an element of undecided truthiness (round 89), `OP_SIZE` of an
affine or bounded element (rounds 97/105), and a canonical
multisig count (round 91). Each such fork therefore cost two of
the six budget units and multiplied the assignments by the true
case's readings, so a fourth fork in a row was unread purely for
budget spent on the true case — although the false case's
readings alone decide the claim, exactly as in rounds 111–112.

Each site now forks only the false case at a charge of one, the
true case left dead in every fork. An element undecided only in
the true case no longer forks at all: that case is left dead and
the false case is followed deterministically — for a canonical
count, through the outcome reading that already leaves an unread
true case dead. So even after six false-case forks exhaust the
budget, a true-case-only undecided element cannot block a false
case that fails on its own.

Reproduced this round against the round-113 code, with honest
Merkle branches at pinned mainnet height 900,030: all 13
rejecting forms in the new test (four and six `OP_IFDUP` forks,
four and six affine `OP_SIZE` forks and four bounded ones, four
and six canonical key counts plain, four in the VERIFY consumer,
four canonical signature counts, both counts canonical twice, the
three sites mixed, and a true-case-only undecided element after
six `OP_SIZE` forks, in both its `OP_IFDUP` and `OP_SIZE` forms)
verified as included before the fix and now reject on both anchor
paths where BIP 66 is enforced (pinned mainnet from 363,725,
pinned Signet at every height), and `embed_anchor` refuses to
construct them.

The new test's boundaries check the budget itself, not just its
presence: a seventh fork of each kind, where the budget is
genuinely exhausted by the false case alone, a fork sequence the
false case survives, a strict-DER second slot, a necessarily
unexecuted branch, the pre-activation form and the unpinned form
still verify.

## What changed

- The `OP_IFDUP`, `OP_SIZE` and canonical-count forks in
  `_false_result_fails` fork only the false case, charged one
  budget unit; an element undecided only in the true case leaves
  it dead. Both anchor paths inherit it (scriptSig, and the
  nested P2WSH witnessScript through round 72), and
  `embed_anchor` refuses to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-114 passage;
  proof-of-concept README test count (217 → 218).
- Tests 217 → **218/218**, demo clean.

## Honest limits

A seventh false-case fork still exhausts the budget and claims
nothing, and the era gate is unchanged, so unpinned and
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
  rounds 74–113).
- This repo's own verifier (round 113) — reproduced against
  it directly (the 13 forms above verified as included
  before the fix).
