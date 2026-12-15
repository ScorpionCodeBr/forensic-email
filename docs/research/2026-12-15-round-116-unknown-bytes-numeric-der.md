# Research Round 116 — 2026-12-15 — Unknown-Bytes Numeric Operands (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 110 gave the simulation a bounded
element — a value between exact bounds — and rounds 110–115 taught
its consumers and producers to read it. But an element of unknown
bytes as a numeric operand was still unread.

## Unknown bytes were unread as a numeric operand

An element picked or rolled up from below the simulated stack has
unknown bytes, and so does the `OP_SIZE` of one. A unary consumer
of it (`OP_1ADD`, `OP_1SUB`, `OP_NEGATE`, `OP_NOT`), a binary
consumer against a constant, a canonical unknown result, an affine
depth form or itself duplicated (`OP_ADD`, `OP_SUB`, `OP_MIN`,
`OP_BOOLAND`, a comparison), and an `OP_WITHIN` with it among the
operands all claimed nothing.

But the numeric opcode itself bounds the operand: past four
encoding bytes execution fails at that opcode — the failure the
reading claims either way — and at four bytes or fewer its
signed-magnitude value lies between -(2**31 - 1) and 2**31 - 1.
That is exactly a round-110 bounded element, and every numeric
consumer already reads one: comparisons and boolean forms off the
bounds, `OP_WITHIN` carrying both bounds as a variable, a count or
index forking over them, and a signature slot (the result encodes
in at most five bytes in a surviving execution, so never a key
form, never strict DER, known non-empty exactly when the bounds
exclude zero — `OP_ABS` then `OP_1ADD` of an unknown element is
known non-zero).

Each such operand is now read as that bounded element before the
unary, binary and `OP_WITHIN` consumers run. The bounds only ever
widen the values the operand can hold — a duplicated unknown read
as two independent bounded elements, an `OP_SIZE` result read at
the full script-number range rather than 0..520 — so every claim
read off them stays sound either way.

Reproduced this round against the round-115 code, with honest
Merkle branches at pinned mainnet height 900,030: all 16 rejecting
forms in the new test (a unary consumer shifted, subtracted,
negated and negated-tested, the `OP_ABS` form shifted to known
non-zero and read as a signature slot; a binary consumer against a
constant added and subtracted, a canonical unknown result, an
affine depth form and itself duplicated, `OP_MIN`, `OP_BOOLAND`
against zero and a comparison; `OP_WITHIN` with the unknown
element as x and as all three operands duplicated; and the
`OP_SIZE` of one read numerically) verified as included before the
fix and now reject on both anchor paths where BIP 66 is enforced
(pinned mainnet from 363,725, pinned Signet at every height), and
`embed_anchor` refuses to construct them.

The new test's boundaries check the reading does not overclaim: a
numeric sequence on the unknown element the false case survives (a
known true verified after it, plain and `OP_MIN` forms), a
strict-DER second slot, a necessarily unexecuted branch, the
pre-activation form and the unpinned form still verify.

## What changed

- `_unknown_numeric` reads an unknown-bytes element as the bounded
  element between the script-number bounds; the unary, binary and
  `OP_WITHIN` consumers in `_false_result_fails` apply it to their
  operands, and the dead plain-binary unknown-bytes branch (round
  84's `OP_NUMEQUALVERIFY`-only reading, now subsumed) is removed.
  Both anchor paths inherit it (scriptSig, and the nested P2WSH
  witnessScript through round 72), and `embed_anchor` refuses to
  construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-116 passage;
  proof-of-concept README test count (219 → 220).
- Tests 219 → **220/220**, demo clean.

## Honest limits

The bounded element forgets correlation (a duplicated unknown is
two independent bounded elements, so `OP_DUP OP_SUB` is not read as
the known zero it is — it claims only through the following
consumer), and the era gate is unchanged, so unpinned and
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
  rounds 74–115).
- This repo's own verifier (round 115) — reproduced against
  it directly (the 16 forms above verified as included
  before the fix).
