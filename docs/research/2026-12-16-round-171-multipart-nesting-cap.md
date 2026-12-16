# Research Round 171 — 2026-12-16 — Nesting Must Fit a Deterministic Cap

**Scope note:** post-v1.0 critical-correctness round
(marco-primeiro exception (c): the round-133/134
canonicalization path). The v1.0 denominator stays complete
at 100%; the live Signet anchor remains an opportunistic
post-v1.0 item and nothing waits on the operator.

## The defect: a crash where a rejection was promised

`_leaves` recursed into multipart parts with no depth cap.
Reproduced before the fix: a message nested 1500
multiparts deep (each level a few dozen bytes) raised
`RecursionError` — a crash, not the `ValueError` rejection
the freeze promises for anything it does not define.
Worse, the depth at which it crashes is set by the
caller's own stack, so the same presented bytes bind for
a verifier with a shallow call chain and kill one with a
deep chain: two honest extractors, two outcomes, decided
by accident — the ambiguity the freeze exists to remove,
at the nesting boundary, as round 170 was at the line
boundary and round 168 at the mailbox boundary. The
quadratic re-scan of inner bodies made the deep case
slow as well as fatal.

## The fix

`mail_canonical.py`: `_leaves` carries a depth and a
multipart deeper than 100 levels rejects with
`ValueError`. Real mail nests a handful of levels
(mixed over alternative over related); 100 is far beyond
that, deterministic, and the same for every reader.
Exactly 100 binds as before, so no well-formed message
changes hash and the FE3 golden vector is unchanged.
`ARCHITECTURE.md` section 2.5 records the rule (that file
has no PT-BR twin).

## Verification

- Reproduced before the fix: 1500 levels raised
  `RecursionError`. After: 100 binds, 101 and 1500 reject
  with `ValueError`.
- 1 new test (`test_mail_canonical.py`):
  `test_multipart_nesting_fits_a_deterministic_cap`.
- Full suite and demo: see the commit message.

## What remains open

Unchanged honest post-v1.0 limits: live public-chain
anchor (Signet/mainnet, opportunistic, no faucet click
gating anything), HTML-only mail form, independent
security review, and the FE4 candidate (binding
preamble/epilogue and part metadata). The core claim is
unchanged: legacy mail issued outside the protocol
carries nothing in its artifacts showing the server
operator did not fabricate it.

## Sources

- RFC 2046 section 5.1 (multipart body parts recurse as
  entities; no depth limit is defined, so the freeze
  defines one): https://datatracker.ietf.org/doc/html/rfc2046
- Rounds 133/134, 168, 170 logs and module, this repo.
