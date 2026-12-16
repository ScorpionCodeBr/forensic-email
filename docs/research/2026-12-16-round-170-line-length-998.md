# Research Round 170 — 2026-12-16 — A Line Must Fit

**Scope note:** post-v1.0 critical-correctness round
(marco-primeiro exception (c): the round-133/134
canonicalization path, after rounds 160–169 worked the
address fields, the mailbox size and the date). The v1.0
denominator stays complete at 100%; the live Signet anchor
remains an opportunistic post-v1.0 item and nothing waits
on the operator.

## The defect: a line longer than any line may be

Rounds 160–169 checked the covered claims' shape and size
but never the physical line carrying them. Reproduced
before the fix, all bound under the hash:

- a 999-octet `Subject:` header line;
- a 999-octet body line, with or without a final line
  ending.

RFC 5322 section 2.1.1 forbids a line of more than 998
characters excluding the CRLF — folding exists precisely
to keep header lines inside that limit, and section 3.5
text is lines of at most 998. Readers and transports that
truncate, wrap or reject such a line disagree with a
reader that binds it as written about the claim it
carries: the exhibit-is-not-the-bound-string defect at
the line boundary, as round 168 was at the mailbox
boundary.

## The fix

`mail_canonical.py`: `canonicalize_mail` now measures
every physical line as transmitted — CRLF or LF ending
excluded, a lone CR counting as the content this freeze
already treats it as — and rejects a line over 998
octets. Exactly 998 binds, in header and body alike, and
a folded header binds however long the unfolded value,
each physical line fitting, so no well-formed message
changes hash and the FE3 golden vector is unchanged.
`ARCHITECTURE.md` section 2.5 records the rule (that file
has no PT-BR twin).

## Verification

- Reproduced before the fix: every form above bound.
  After: all reject; the at-limit and folded forms bind.
- 1 new test (`test_mail_canonical.py`):
  `test_message_line_fits_998_octets`.
- Full suite 307/307 (1 new), demo exit 0.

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

- RFC 5322 sections 2.1.1 (line length limit: at most 998
  characters excluding the CRLF) and 3.5 (text lines):
  https://datatracker.ietf.org/doc/html/rfc5322
- Rounds 133/134, 160–169 logs and module, this repo.
