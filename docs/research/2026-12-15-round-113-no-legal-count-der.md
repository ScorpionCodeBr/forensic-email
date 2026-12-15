# Research Round 113 — 2026-12-15 — No-Legal-Count Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. A multisig count with no legal value at all
was the named honest limit of round 112.

## An empty option list is failure at the consumer, not no fork

Round 111 forks the false case over every legal value a crossing
count can hold, and `_count_options` returns an empty list where no
legal value survives — an affine depth form stepping over the whole
legal range, as `32*base-1` (-1, 31, 63, ...) steps over the key
count's 0..20, or `4*base-1` (-1, 3, 7, ...) steps over a signature
count's 0..2 under two keys. The consumer fork treated that empty
list as no fork and claimed nothing, although it is the strongest
reading of all: every value the element can hold is one the
consumer does not survive — outside the legal range, or past the
four-byte script-number encoding limit, execution fails at the
consumer itself, which is the failure the reading claims either
way. Round 112's index already read its empty case exactly so. The
empty list now claims that failure directly, for the key count and
for the signature count the resolved layout locates, at no
fork-budget cost — so it also holds under a second unknown
conditional whose budget a wide count would exhaust, and inside a
crossing key count's forks where the layout locates it.

Reproduced this round against the round-112 code, with honest
Merkle branches at pinned mainnet height 900,030: all 10 rejecting
forms in the new test (no-legal key count plain and VERIFY, the
shifted `32*base-2` and the from-above `21-32*base` steppings,
no-legal signature counts under two keys plain and VERIFY and
under zero keys, the crossing key count whose layout locates the
stepping signature count, and the no-legal key count under a second
unknown conditional) verified as included before the fix and now
reject on both anchor paths where BIP 66 is enforced (pinned
mainnet from 363,725, pinned Signet at every height), and
`embed_anchor` refuses to construct them. One first-draft form
(`-32*base-1`) already rejected before the fix under round 98's
negated-form reading and was replaced by the from-above stepping,
so every form in the test is one only this round closes.

One older boundary form (round 103: `32*base-1` as a multisig
count crossing the legal values) now rejects for the same reason,
so its boundary moved to the surviving variant, a crossing
`base-1` count whose operands reach below the simulated stack.

The new test's boundaries check the reading itself, not just its
presence: the stepping count dropped, `4*base-1` as a key count
(where it is legal: 3, 7, 11, 15, 19) whose consumer result the
false case survives in a branch, a stack too short to locate the
signature count, a strict-DER second slot, a necessarily
unexecuted branch, the pre-activation form and the unpinned form
still verify.

## What changed

- The multisig consumer simulation claims necessary failure when
  `_count_options` returns an empty list, key count first and then
  the signature count its layout locates, spending no fork budget.
  Both anchor paths inherit it (scriptSig, and the nested P2WSH
  witnessScript through round 72), and `embed_anchor` refuses to
  construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-113 passage;
  proof-of-concept README test count (216 → 217).
- Tests 216 → **217/217**, demo clean.

## Honest limits

A wide count or index whose readings exhaust the fork budget still
claims nothing, and the era gate is unchanged, so unpinned and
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
  rounds 74–112).
- The count limits already modelled in this repo's verifier:
  counts read as script numbers of at most four bytes, a key
  count outside 0..20 or a signature count outside 0..keys
  failing execution at the consumer (rounds 86/93/111).
- This repo's own verifier (round 112) — reproduced against
  it directly (the 10 forms above verified as included
  before the fix).
