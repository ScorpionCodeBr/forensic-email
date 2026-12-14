# Research Round 89 — 2026-12-14 — Unknown-OP_IFDUP Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 88 left an `OP_IFDUP` on an undecided
element unread. This round closes it.

## Duplicated or not is decidable

The consumer simulation (`_false_result_fails`) stopped at an
`OP_IFDUP` whose top element's truthiness it cannot decide: a
canonical unknown result (`b"\x01"` or `b""`, round 85), unknown
bytes (a digest of one), or a depth element at offset 0, whose
unknown base decides it (round 82). But whether the element is
duplicated is the only unknown, so the simulation now forks over
every assignment of the undecided cases — under the same six-case
budget as round 88's conditional fork — and claims exactly when
every fork necessarily fails the false case:

- **Canonical unknown**: duplicated it resolves exactly to
  `b"\x01"` over `b"\x01"`, unduplicated to `b""`, so
  `OP_IFDUP OP_VERIFY OP_VERIFY OP_VERIFY` on one fails the
  false case either way (the duplicated pair verified, then the
  false result; or the `b""` verified at once), as do nested
  `OP_IFDUP` forms and an `OP_IFDUP` feeding a conditional that
  returns in both branches.
- **Unknown bytes**: duplicated they stay unknown bytes, and the
  falsy form's bytes stay unread, so a digest of a canonical
  result under `OP_IFDUP OP_VERIFY OP_0 OP_VERIFY` fails either
  way.
- **Depth at offset 0**: either an unknown positive value
  duplicated or the zero `b""` unduplicated.

Reproduced this round against the round-88 code, with honest
Merkle branches at pinned mainnet height 900,030: 2-of-2 plain
forms with a padded-r last slot and each consumer above all
verified as included.

Boundaries kept deliberate. A fork the false case may survive
(the duplicated `b"\x01"` verified, then a known true; a digest
verified, then a known true), a strict-DER second slot, a
necessarily unexecuted branch, the pre-activation form and the
unpinned form still verify.

## What changed

- `_false_result_fails` forks on an `OP_IFDUP` over an undecided
  element (canonical unknown, unknown bytes, depth at offset 0),
  recursing on cloned state under the round-88 six-case budget,
  and claims exactly when every fork necessarily fails the false
  case. Both anchor paths inherit it (scriptSig, and the nested
  P2WSH witnessScript through round 72), and `embed_anchor`
  refuses to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-89 passage;
  proof-of-concept README passage and test count.
- Tests 192 → **193/193**, demo clean.

## Honest limits

A multisig consumer whose counts are unknown or
canonical-unknown, a depth element in a signature or key slot, a
timelock consumer, and a conditional closing one opened before
the form stay unread for encoding; the era gate is unchanged, so
unpinned and pre-activation forms stay placeholders. None of
this touches the legacy answer: mail issued outside the
protocol still carries nothing in its artifacts showing the
operator did not fabricate it.

## Sources

- BIP 66 (Strict DER signatures), Specification: every
  signature passed to OP_CHECKSIG, OP_CHECKSIGVERIFY,
  OP_CHECKMULTISIG or OP_CHECKMULTISIGVERIFY to which ECDSA
  verification is applied must be strict DER; a signature
  failing the encoding check fails the entire script
  immediately (bitcoin.org/bip/66, consulted 2026-12-14, via
  rounds 74–88).
- Bitcoin Wiki, Script: OP_IFDUP duplicates the top element if
  it is not 0 (Bitcoin Wiki, consulted 2026-12-14, via rounds
  48–88).
- This repo's own verifier (round 88) — reproduced against it
  directly (the forms above verified as included before the
  fix).
