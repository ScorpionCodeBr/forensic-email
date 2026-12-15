# Research Round 137 — 2026-12-15 — Multipart Closing Delimiter

**Scope note:** post-v1.0 critical-correctness round (marco-primeiro
exception (c): the round-134 acceptance path's claim that one
presented message hashes one way). The v1.0 denominator stays
complete at 100%; the live Signet anchor remains an opportunistic
post-v1.0 item and nothing waits on the operator.

## The defect: silent truncation

Probing the FE3 canonicalizer's multipart splitter reproduced a
silent-truncation defect in the same family as rounds 135–136. A
multipart body with no closing boundary delimiter
(`--boundary--`) dropped its last part without a trace:

- A two-part message (plain body + attachment) presented without
  the closing delimiter canonicalized with **no attachment** —
  byte-for-byte the same triple, and therefore the same hash, as
  the one-part message that never had the attachment.
- Other extractors disagree with that reading: common parsers
  include the unterminated final part, and strict ones reject.
  So the same presented bytes hashed two ways depending on the
  extractor — exactly the ambiguity the freeze exists to remove,
  and a presenter could shop between extractions.

RFC 2046 section 5.1.1 defines the closing delimiter as part of
the multipart grammar; a body that never closes is malformed,
not a shorter message.

## The fix

`mail_canonical.py` now requires the closing delimiter at every
multipart level (nested multiparts included) and rejects
otherwise. Transport padding after the closing delimiter still
closes, per RFC 2046. The acceptance set shrank to what the
freeze already implied; no previously accepted well-formed
message hashes differently and the FE3 golden vector is
unchanged, so no new tag (same pattern as rounds 135–136).
Preamble/epilogue text remains outside the hash, as recorded in
round 136 — that is the FE4 candidate, unchanged.

## Verification

- 1 new test (`test_mail_canonical.py`): truncated two-part and
  one-part bodies reject, a delimiter-free body rejects, a
  nested multipart missing its own closing delimiter rejects
  even when the outer one closes, and transport padding after
  the closing delimiter still closes.
- Full suite **274/274** (was 273), demo clean, golden vector
  unchanged.

## What remains open

Unchanged honest post-v1.0 limits: live public-chain anchor
(Signet/mainnet, opportunistic, no faucet click gating
anything), HTML-only mail form, independent security review,
and the FE4 candidate (binding preamble/epilogue and part
metadata). The core claim is unchanged: legacy mail issued
outside the protocol carries nothing in its artifacts showing
the server operator did not fabricate it.

## Sources

- RFC 2046 section 5.1.1 (multipart body syntax, closing
  boundary delimiter, transport padding);
  rounds 133–136 logs and modules, this repo.
