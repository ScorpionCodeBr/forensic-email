# Research Round 115 — 2026-12-15 — Bounded Arithmetic Results (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 110 gave the simulation a bounded
element — a value between exact bounds, either side possibly open —
and every consumer learned to read it. But several arithmetic
results that are exactly such a value were still unread.

## Arithmetic leaving {0, 1} was unread

A canonical unknown result is 0 or 1, so round 87 read a numeric
consumer of one over that pair — but only while the result stayed
inside {0, 1}: `OP_1ADD`, `OP_1SUB` and `OP_NEGATE` of one, and
two canonical results (or a canonical result and a constant)
added or subtracted past {0, 1}, stayed unread. The same held
where an affine depth form met a canonical unknown result in
`OP_ADD` / `OP_SUB` (the honest limit recorded since rounds
95–103), and where an `OP_MIN` / `OP_MAX` was not decided by the
offset — a depth element against a larger constant, a canonical
result against a depth element at offset 0 or crossing zero, two
affine forms crossing each other.

Every one of those results is a value between exact bounds: 1..2,
-1..0, 0..2, 2..3, the affine bounds shifted by 0..1, the
minimum's or maximum's bounds read off both operands. That is
exactly the round-110 bounded element, and its consumers already
read it — comparisons and boolean forms off the bounds,
`OP_WITHIN` carrying both bounds, bytewise equality by disjoint
ranges, a multisig count or `OP_PICK` / `OP_ROLL` index forking
over the bounds, `OP_SIZE` forking over its encoding sizes, and
a signature or key slot (at most five encoding bytes in a
surviving execution: each numeric operand ran at four bytes or
fewer, or the script failed at that opcode, the failure the
reading claims either way — so never a key form, never strict
DER, known non-empty exactly when the bounds exclude zero).

Each site now leaves that bounded element: finite bounds where
both operands are finite, one side open where an affine form is.
The bounds only ever widen the values the result can hold (a
result set with a gap, an affine form and a canonical result
treated as independent), so every claim read off them stays
sound either way.

Reproduced this round against the round-114 code, with honest
Merkle branches at pinned mainnet height 900,030: all 17
rejecting forms in the new test (a canonical result shifted,
subtracted and negated, the 1..2 form compared past 0, read as
a signature slot and by disjoint-range equality; canonical
plus canonical, canonical plus 2, canonical minus 1; a depth
element plus and minus a canonical result and a canonical
result minus a depth element; a depth element's maximum and
minimum against 5, a canonical minimum against a depth element
at offset 0, a canonical maximum against a zero-crossing depth
form, and two crossing affine forms' maximum) verified as
included before the fix and now reject on both anchor paths
where BIP 66 is enforced (pinned mainnet from 363,725, pinned
Signet at every height), and `embed_anchor` refuses to
construct them.

The new test's boundaries check the reading does not overclaim:
a bounded sequence the false case survives (a known true
verified after it), a strict-DER second slot, a necessarily
unexecuted branch, the pre-activation form and the unpinned
form still verify. Twenty boundary forms across ten older tests
stood on exactly these unread results (a canonical result
shifted then dropped, a depth element's minimum or maximum, an
affine form plus a canonical result, a canonical result plus 1
verified before the false result); each is updated to the
surviving variant, as in rounds 112–113.

## What changed

- The unary shift/negation of a canonical unknown result, the
  binary canonical/constant result leaving {0, 1}, affine-plus-
  or-minus-canonical arithmetic, and an undecided `OP_MIN` /
  `OP_MAX` in `_false_result_fails` now leave the round-110
  bounded element between their exact bounds. Both anchor paths
  inherit it (scriptSig, and the nested P2WSH witnessScript
  through round 72), and `embed_anchor` refuses to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-115 passage;
  proof-of-concept README test count (218 → 219).
- Tests 218 → **219/219**, demo clean.

## Honest limits

The bounded element forgets correlation (an affine form and the
canonical result it was added to are independent afterwards, a
result set's gaps are filled), so a consumer that only the
correlation decides still claims nothing, and the era gate is
unchanged, so unpinned and pre-activation forms stay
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
  rounds 74–114).
- This repo's own verifier (round 114) — reproduced against
  it directly (the 17 forms above verified as included
  before the fix).
